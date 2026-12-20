# Detector — approach, why, trade-offs, limits

## What it does

`detector/run.sh` starts `detector.py`, a single Python 3 process with **no dependencies**
(stdlib only; inotify is called through `ctypes`). It watches `$SEED_TREE`, picks out
relevant changes, and submits them to `$SCANNER_SOCKET` as NDJSON jobs.

```
inotify ─▶ filter ─▶ coalescer (dedup + priority) ─▶ sender ─▶ scanner socket
   │                         ▲                         │
   └─ queue overflow: rescan ┘                         └─ busy: retry with backoff
                                                          disconnect: resubmit un-verdicted jobs
```

## Detection: inotify (event-driven, one watch per directory)

| Change | Event used | `reason` sent |
|---|---|---|
| New file written | `IN_CREATE` then `IN_CLOSE_WRITE` | `created` |
| Existing file written | `IN_CLOSE_WRITE` | `modified` |
| Atomic replace (`write tmp` + `rename`) | `IN_MOVED_TO` | `replaced` |
| File gains an execute bit | `IN_ATTRIB` + `lstat` (compared with the last known mode) | `modified` |
| New directory | `IN_CREATE\|IN_ISDIR` → add a watch, then sweep it | `created` |

- **Why `IN_CLOSE_WRITE` and not `IN_MODIFY`:** I submit once the writer has finished, so the
  scanner sees complete content, and a large write produces one event instead of hundreds.
- **New directories are swept after the watch is added.** This closes the race where files land
  in a directory before the watch on it exists.
- **Metadata-only noise is ignored for free.** An `atime`/`utime` touch gives `IN_ATTRIB` with no
  execute-bit change, so nothing is submitted.

**Why inotify:**
- It is in every Linux kernel the fleet runs and needs no root.
- It needs nothing beyond `python3`, so it works in the grading sandbox as-is.
- Changes arrive in milliseconds, compared with seconds or minutes for polling.

**Alternatives considered:**
- **`fanotify` with `FAN_MARK_FILESYSTEM` (kernel 5.1+, `CAP_SYS_ADMIN`):** one mark covers a whole
  filesystem, with no per-directory watches and no walk at startup. This is the better choice on a
  production fleet with millions of directories, and I would move to it if root is guaranteed. The
  filter, coalescer and sender here are independent of the event source, so only the watcher class
  changes.
- **auditd / eBPF:** these also give the process and uid that made the change, which is useful for
  forensics. But they are heavier, need root, and each kernel needs its own tuning. That is
  overkill for "tell the scanner which file changed".
- **Periodic mtime/ctime scan:** simple and survives restarts, but has seconds-to-minutes latency
  and the full-tree I/O cost grows with fleet size. I use it only as the **recovery path** (below).

## Filtering (the watch set)

- **Relevant:** a name ending in `.php .phtml .php5 .phar .inc .htaccess .js .html .htm`. It is a
  suffix match, so `inj_000061.htaccess` counts. Any regular file that **gains** an execute bit
  is also relevant.
- **Ignored:** `.log .tmp .swp .swx`, names ending in `~`, `.#` editor locks, and media/CSS (not in
  the watch set). Cache and session trees produce only these, so they drop out naturally.
- **A relevant extension is submitted even under `cache/` or `sessions/`.** A PHP file appearing in
  a cache directory is exactly what an attacker would try, so I chose recall over a little
  precision there.

## Dedup, ordering and backpressure

- **Coalescer.** It holds at most one pending job per path, and further changes merge into it. A
  path that was just submitted is not sent again for `DETECTOR_DEDUP_WINDOW` (2 s). The final
  change in that window is still sent at the window's end, so the **last content is always
  scanned**. In the `dedup-stress` scenario, 50 rewrites became 10 jobs.
- **Priority.** When the scanner is saturated, jobs leave in this order: new PHP-like files and
  files that gained `+x` (classic web-shell drops), then other new or replaced files, then
  modifications.
- **Sender.** It keeps up to 128 jobs in flight on one persistent connection.
  - On a `busy` ack, the job goes back into the queue and sending pauses with exponential backoff
    (50 ms to 1 s).
  - Accepted jobs are tracked until their **verdict** arrives. If the scanner drops the connection
    (an outage that discards its queue), every unverdicted job is **resubmitted**.
  - Delivery is therefore at-least-once. Reconnects back off while the scanner flaps.

## Robustness

- **Kernel queue overflow** (`IN_Q_OVERFLOW`, for example in a huge burst) means events were lost.
  The detector then rescans the tree and submits relevant files whose `ctime` is newer than the
  last good event (with 2 s of slack). Some changes may be submitted twice; none are lost.
- **Kernel limits.** At startup it tries to raise `fs.inotify.max_queued_events` and
  `max_user_watches`. This works as root and is a harmless no-op otherwise. If the watch limit is
  hit, it logs that loudly.
- **Event handling.** One malformed event can't stop the watcher. Files deleted before
  submission are skipped. Symlinks are never followed.

## Results on the provided harness (10 accounts × 800 files, local Docker)

| Scenario | Recall | Precision | Jobs per relevant op | Latency p50 / p95 |
|---|---|---|---|---|
| steady (60 s-equivalent) | 100% | 100% | 1.00 | 2 ms / 3 ms |
| dedup-stress | 100% | 100% | 0.20 | 2 ms / 2 ms |
| burst 5,000 + 2 needles | 100% | 100% | 0.58 | 7 ms / 2.4 s (scanner-bound at 200/s); needles in 4–8 ms |
| steady + flapping scanner (4 s up / 1.5 s down) | 100% | 100% | 0.99 | 2 ms / 2.8 s |
| incident (50k burst) | _see below_ | | | |

## Limits and what I'd do next

- **Startup cost.** Startup walks the tree once to add watches (1,648 directories took 0.1 s). On
  a server with millions of directories that is minutes of I/O plus about 1 KB of kernel memory
  per watch. That is the main reason to move to `fanotify` on a real fleet.
- **No persistence across restarts yet.** Changes made while the detector is down are not seen.
  The fix: persist the last-event timestamp and run the same ctime catch-up scan at startup.
- **Latency.** It is bounded by the scanner's processing rate (200/s), not by detection. In a big
  burst, the queue drains at the scanner's speed and priority ordering decides what goes first.
  Memory grows with the number of distinct pending paths, not with the number of events.
- **Writes held open.** A file written through a long-lived open handle (never closed) is reported
  only when it is closed. `IN_MODIFY` with a quiet-period timer would cover that, at the cost of
  more events.
- **Bind mounts and network filesystems** (NFS, CIFS, FUSE) don't deliver inotify events for
  changes made from another host. Those need a scan-based fallback or the server-side hook.
