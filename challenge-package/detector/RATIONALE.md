# Detector: approach, why, trade-offs, limits

## What it does

`detector/run.sh` starts `detector.py`, a single Python 3 process with **no dependencies**.
It uses only the stdlib and calls the kernel APIs through `ctypes`. It watches `$SEED_TREE`,
keeps only the relevant changes, and submits them to `$SCANNER_SOCKET` as NDJSON jobs.

```
fanotify (filesystem mark) ─┐
     or inotify (fallback) ─┴▶ filter ─▶ coalescer (dedup + priority) ─▶ sender ─▶ scanner
                                   ▲                                  │
            queue overflow: rescan ┘                                  ├─ busy: retry with backoff
                                                                      └─ disconnect: resubmit
                                                                         jobs with no verdict yet
```

## Detection: fanotify with a filesystem mark, falling back to inotify

Target environment: a shared host with **thousands of accounts and millions of files**, where we
have root.

**Default: `fanotify` with `FAN_MARK_FILESYSTEM` and `FAN_REPORT_DFID_NAME` (kernel 5.9 or newer).**
- **One mark covers the whole filesystem that holds the tree.** There is no per-directory watch
  and no tree walk before detection starts. New directories, and deep trees unpacked in one go,
  are covered from the first byte, so there is no race against setting up watches.
- **Each event carries a parent-directory handle and a file name.** The detector turns the handle
  into a path with `open_by_handle_at` and `/proc/self/fd`, using a short-lived cache that is
  cleared whenever a directory is renamed.
- **Events outside `$SEED_TREE` on the same filesystem are dropped in userspace.** On a real host
  `/home` is normally its own filesystem, so there are few of them.
- **The queue is unlimited** (`FAN_UNLIMITED_QUEUE`), so the kernel does not drop events during
  a burst.

**Why not inotify as the primary:** inotify needs one watch per directory.
- At this scale that means a full tree walk at startup, which takes minutes of I/O.
- It also means about 1 KB of unswappable kernel memory per watch (hundreds of MB to GB per
  host), plus raising `max_user_watches`.
- It has a race on new directories: files can be written before the watch on the directory is
  added. I close that race by sweeping each new directory after watching it.

**Fallback: inotify.** If fanotify isn't available (older kernel, no `CAP_SYS_ADMIN`, or a
filesystem without file-handle support such as overlayfs), the detector logs this and switches to
inotify automatically. It then walks the tree to add a watch on every directory, and also tries to
raise the inotify limits. Both backends feed the same filter, dedup and sender code. Set
`DETECTOR_BACKEND` to `fanotify` or `inotify` to force one.

**Other options I rejected:**
- **auditd / eBPF.** These would also tell us *which process and uid* made the change, which is
  great for forensics. But they are heavier, need tuning for each kernel, and auditd has a
  noticeable syscall overhead across the whole host. That is more than "tell the scanner which
  file changed" needs.
- **Periodic mtime/ctime scan.** Latency would be seconds to minutes, and every pass would read
  the whole tree. I use a scan only as the recovery path (see Robustness).

## Which events count

| Change | Event | `reason` |
|---|---|---|
| New file written | `CREATE` + `CLOSE_WRITE` | `created` |
| Existing file written | `CLOSE_WRITE` | `modified` |
| Atomic replace (write a temp file, then rename it over the target) | `MOVED_TO` | `replaced` |
| File gains an execute bit | `ATTRIB` + `lstat` (compared with the mode seen before) | `modified` |

- **`CLOSE_WRITE` rather than `MODIFY`:** the job is sent once the write is complete, so the
  scanner sees whole content. One large write also gives one event instead of hundreds.
- **fanotify merges queued events on the same file** (for example `CREATE|CLOSE_WRITE` in one
  record). Every bit in the record is handled, in causal order.
- **Telling `+x` apart from metadata noise.** An `atime`/`utime` touch also raises `ATTRIB`. A job
  is sent only when the file **becomes** executable. Under fanotify, a background walk learns
  which files are already executable. Until that walk finishes, any `ATTRIB` on an executable file
  is submitted, favouring recall over precision.

**Watch set:**
- **Relevant:** any name ending in `.php .phtml .php5 .phar .inc .htaccess .js .html .htm`. It is a
  suffix match, so `inj_000061.htaccess` counts. Any regular file that gains `+x` is also relevant.
- **Ignored:** `.log .tmp .swp .swx`, names ending in `~`, `.#` editor locks, and media/CSS (not in
  the watch set). Cache and session trees produce only these, so they drop out naturally.
- **Relevant extensions are submitted even under `cache/`.** A PHP file appearing in a cache
  directory is an attacker move, so I keep recall over a little precision there.

## Dedup, priority, backpressure

**Targets agreed with the Product Owner:**
- Under normal load, a relevant change reaches the scanner within about **2 s**.
- During a burst, the scanner (about 200 jobs/s) is the bottleneck. The riskiest files may be
  scanned first, provided backpressure is respected and nothing is starved.

- **Coalescer:** at most one pending job per path, and new changes merge into it.
  - A path that was just submitted is held for `DETECTOR_DEDUP_WINDOW` (default 1 s). This keeps
    a repeat edit of the same file within the 2 s target.
  - The **last change inside the window is still sent** when the window ends, so the final
    content is always scanned.
- **Priority:** when the scanner is saturated, jobs go out in this order:
  1. new PHP-like files and files that gained `+x` (classic web-shell drops);
  2. other new or replaced files;
  3. modifications.

  Within a priority level, the oldest job goes first.
- **Aging (anti-starvation):** a job that has waited longer than `DETECTOR_MAX_WAIT` (default
  30 s) goes next, whatever its priority. Under a sustained flood, ordinary edits are delayed but
  never stuck indefinitely. This bounds the risk of a change that looks harmless never being
  scanned.
- **Sender:** keeps up to 128 jobs in flight on one persistent connection.
  - On a `busy` ack, the job goes back into the queue and sending pauses with exponential backoff
    (50 ms up to 1 s).
  - Accepted jobs are tracked until their **verdict** comes back. If the scanner drops the
    connection, which in an outage throws away its queue, every job still waiting for a verdict
    is **resubmitted**. Delivery is at-least-once.
  - When the scanner flaps, reconnects back off instead of spinning.

## Robustness

- **Queue overflow (inotify, or a capped fanotify queue).** The detector rescans the tree and
  submits relevant files with a `ctime` newer than the last good event, with 2 s of slack. That can
  produce duplicates but never loses a change.
- **Bad events and vanished files.** One malformed event can't kill the watcher. Files deleted
  before they are submitted are skipped. Symlinks are never followed.

## Results on the provided harness (10 accounts × 800 files, Docker Desktop, kernel 6.18)

| Scenario | Backend | Recall | Precision | Jobs per relevant op | Latency p50 / p95 |
|---|---|---|---|---|---|
| steady | fanotify | 100% | 100% | 1.00 | 2 ms / 3 ms |
| dedup-stress (50 rewrites of 5 files) | fanotify | 100% | 100% | 0.30 (1 s window) | 2 ms / 2 ms |
| burst 5k + 2 needles | fanotify | 100% | 100% | 0.58 | 10 ms / 2.1 s; needles in 6–10 ms |
| steady + flapping scanner (4 s up / 1.5 s down) | fanotify | 100% | 100% | 0.99 | 2 ms / 2.8 s |
| incident (steady → 50k burst → steady) | inotify | 100% | 100% | 0.32 | 22 s / 59 s (scanner-bound) |
| incident (steady → 50k burst → steady) | fanotify | 100% | 100% | 0.32 | 19 s / 56 s (scanner-bound); new `.php` needle in 4.4 s |

**Why incident latency is high:** that is scanner capacity, not detection. A 50k-change burst
touched 15.4k distinct files, which is about 16k jobs after dedup. At the scanner's 200 jobs/s
that takes about 80 s to drain whatever the detector does. Priority decides what goes first.

## Limits and next steps

- **Restarts (agreed scope for Phase 1: start fresh from "now"):** changes made while the
  detector is down are not seen. In production that is a real gap, because a web shell dropped
  during a restart would go unnoticed. Planned design:
  - Every few seconds, write a **checkpoint**: the time of the last event fully processed.
  - On startup, mark the filesystem first, then run a **catch-up scan** for relevant files whose
    `ctime` is newer than the checkpoint, minus some slack. `ctime` can't be set from userspace,
    so back-dated mtimes don't hide changes.
  - Feed those files through the same coalescer at a lower priority than live events.
  - Also persist the **unsent queue** on shutdown, so a graceful restart loses nothing.
  - The catch-up scan costs a tree walk. It is only needed after downtime, and its I/O can be
    rate-limited.
  the last-event timestamp and run the same ctime catch-up scan at startup.
- **Writes through a long-lived open handle** are reported only when the file is closed. Adding
  `MODIFY` with a quiet-period timer would cover that.
- **`touch` on a relevant file** triggers `CLOSE_WRITE`, because coreutils opens the file for
  writing, so it is submitted. I deliberately don't filter on "mtime unchanged": attackers back-date
  mtimes (timestomping).
- **Multiple filesystems:** if `$SEED_TREE` spans several (for example `/home`, `/home2` or bind
  mounts), each needs its own mark. **Network filesystems** (NFS, CIFS) never see changes made by
  other hosts and need a scan-based fallback.
- **Python throughput:** fine for tens of thousands of events per second. For more, port the same
  design to Go or C, or move the filtering into the kernel with fanotify `FAN_MARK_IGNORE`
  rules or BPF.
