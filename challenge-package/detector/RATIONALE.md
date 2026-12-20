# Detector: rationale (Phase 2: scale, noise, durability)

`detector/run.sh` starts `detector.py`, a single Python 3 process with **no dependencies**
(stdlib only; kernel APIs are called through `ctypes`). It watches `$SEED_TREE` and submits
relevant changes to `$SCANNER_SOCKET`.

```
fanotify FS mark ─┐                  ┌──────── Coalescer ────────┐
 (inotify fallback)┴▶ filter ─▶ dedup │ priority ▸ fair per account │ ─▶ Sender ─▶ scanner
        │                            │ aging ▸ memory cap → dirty dirs│    │ congestion window
        └ overflow: ctime rescan ───▶└────────────┬───────────────┘    │ busy ⇒ shrink + retry
                                   Spool (disk, 1 s): queue + unverdicted + checkpoint
                                   restart ⇒ reload + ctime catch-up from checkpoint
```

## The central trade-off: I chose never-lose over strictly bounded resources

You can't have both. A burst can produce more distinct changed files than any fixed buffer
holds, and the scanner drains at only about 200 jobs/s. So when the backlog outgrows the
budget, something has to give: **drop work** (bounded, lossy) or **keep it and pay with
resources and latency** (lossless, not strictly bounded).

**I chose never-lose.** Here is why that is the right call for this product:
- **The cost of a miss is unbounded; the cost of a delay is bounded.** The one change that
  matters, the web shell, is by definition indistinguishable from the 20,000 rewrites around it
  until it has been scanned. Any shedding policy can shed it. A delayed scan still catches it.
- **Attackers control the load.** A lossy design hands them a switch: flood the box, and the
  real payload falls off the end of the queue.
- **"Silently lost" is the failure the brief singles out.** Latency is already traded away
  explicitly (priority, aging), so delay is a visible, managed cost.

**I don't let resources grow blindly. Growth is shaped so it stays proportional to the
filesystem, not to the attack:**

| Resource | Bound |
|---|---|
| Pending queue | **One entry per distinct path**, whatever the number of events: 50k events became about 15k entries. |
| Above `DETECTOR_MAX_PENDING` (default 200k) | The detector **degrades instead of dropping**. New changes are recorded per *directory* (dirty dirs), and those directories are re-scanned by `ctime` once the backlog drains. Memory is then bounded by the number of directories. The cost is extra scan I/O and coarser prioritisation for those files. |
| Scanner load | **Strictly bounded** by the congestion window (below). The unbounded part lives in our queue, never in the scanner. |
| Disk | The spool is the size of the backlog: about 100 B per pending path. |
| Kernel queue | `FAN_UNLIMITED_QUEUE`. Under fanotify the kernel holds events until we read them. See the strongest objection below. |

So the guarantee is: **every change is submitted at least once, possibly late, possibly
twice.** The cost is memory and disk proportional to *distinct* changed files, extra I/O
during extreme floods, and latency for low-risk edits.

**Confirmed with the Product Owner:**
- **Occasional duplicate scans are acceptable and expected.** Missing a malicious change is the
  worst outcome.
- **A small local state file (`/var/lib/detector`) is acceptable**, if it stays small and
  efficient.

**State footprint:**
- One JSON file of about 100 bytes per pending path. It is empty when idle, and was about 1.5 MB
  at the peak of the 50k burst.
- Written atomically (tmp + fsync + rename), **only when the queue has changed**, plus one write
  every 10 s to advance the checkpoint. An idle host costs one tiny write per 10 s.
- If the state directory isn't writable, the detector falls back to `/tmp/detector-state` and
  logs a warning.

## How each Phase 2 requirement is met

**1. The scanner is never overwhelmed: credit-based flow control.**
- The sender keeps a **congestion window** over jobs the scanner has received but not yet given
  a verdict for. That is effectively the scanner's own queue.
- **Window updates:**
  - each verdict that comes back with low queueing delay: `+1/window` (additive increase);
  - queueing delay above 250 ms: `×0.9`;
  - a `busy` ack: `×0.5` plus a pause.
- **Queueing delay** is the verdict RTT minus the recent *minimum* RTT, so a scanner with a
  fixed verdict latency isn't mistaken for congestion.
- **Why keep the scanner's queue short and the backlog on our side:** a job inside the scanner's
  FIFO can't be reordered, but a job in our queue can. That is the bufferbloat lesson.
- **Result:** in the 5k burst, `busy` dropped from 120 to **0** at the same 200/s throughput,
  and the window settled at about 45.

**2. The same file is not submitted repeatedly within a short window.**
- At most **one pending job per path**. New changes merge into it.
- A path that was just submitted is held for 1 s (trailing edge, so the **final** content is
  always scanned).
- Because the backlog now waits in our queue, more rewrites merge during bursts: 0.45 jobs per
  change in the 5k burst, down from 0.61.

**3. The one change that matters is not buried.**
- **Risk priority:** new PHP-like files and files that gained `+x` go first, then other new or
  replaced files, then modifications.
- **Fair per account:** start-time fair queuing on a per-account virtual clock, within each
  priority. One account rewriting 20k files can't push another account's single new file to
  the back.
- **Aging as a capacity share:** jobs that have waited more than 30 s get 1 in 5 submissions,
  so nothing starves while risky files keep 80% of capacity. A first version gave aged jobs
  absolute precedence. In an 80 s backlog that turned the queue back into FIFO and delayed the
  planted files to 41–70 s, so I changed it.

**4. A new or changed file is never silently lost.** Every loss path is closed explicitly:

| Loss path | Mitigation |
|---|---|
| Scanner `busy` | Requeue with backoff |
| Scanner drops its queue (outage) | Accepted jobs are tracked until **verdict** and resubmitted after reconnect |
| Kernel event-queue overflow | `ctime` rescan from the last good read |
| Our memory cap | Dirty-directory degradation, not drop |
| Detector crash or restart | Spool + checkpoint + catch-up (next item) |
| File deleted before submit | Skipped and counted. There is nothing left to scan. |

**5. The scanner is briefly unavailable: what happened meanwhile is kept.**
- Detection never stops. Changes keep queuing (merged) while the scanner is down.
- At most every 1 s, and only when something changed, the **spool** atomically writes (tmp + fsync + rename) three things to
  `DETECTOR_STATE_DIR`: the unsent queue, the jobs sent but not yet verdicted, and a
  **checkpoint** (everything observed before it is in the snapshot).
- **On restart:**
  1. the filesystem mark goes up first;
  2. the spool is reloaded;
  3. a `ctime` scan from the checkpoint catches up on the downtime. `ctime` can't be set from
     userspace, so timestomped mtimes don't hide a change.
- **Crash test.** The scanner was stopped, files changed, the detector was `kill -9`'d, more files
  changed, then both restarted. **All 7 changes were delivered:** 2 from the spool, 3 from the
  catch-up scan (including a `chmod +x`), and 2 live.

## Detection approach (from Phase 1, unchanged)

- **fanotify with `FAN_MARK_FILESYSTEM` and `FAN_REPORT_DFID_NAME`** (kernel 5.9 or newer; we have
  root). One mark covers the whole filesystem. There are no per-directory watches and no
  startup walk, and new directories are covered from the first byte. At thousands of accounts
  and millions of files, inotify would need one watch per directory: a minutes-long walk and
  about 1 KB of kernel memory per directory.
- **inotify is the automatic fallback** (older kernel, no `CAP_SYS_ADMIN`, overlayfs). Both
  backends feed the same pipeline.
- **Events used:**
  - `CLOSE_WRITE`: the write is complete, so the scanner sees whole content;
  - `CREATE`: to tell `created` from `modified`;
  - `MOVED_TO`: `replaced`;
  - `ATTRIB` + mode check: gained `+x`. An `atime`-only touch is ignored.
  - fanotify merges events on the same file, so every bit of a merged event is replayed in
    order.
- **Watch set** (suffix match): `.php .phtml .php5 .phar .inc .htaccess .js .html .htm`, plus any
  file that gains `+x`. **Ignored:** `.log .tmp .swp ~` and media/CSS.
- **Rejected:**
  - **auditd/eBPF:** they give process attribution, but are heavier and need tuning for each
    kernel;
  - **periodic scanning:** seconds-to-minutes latency and full-tree I/O. Scanning is used only for
    recovery.

## Results (10 accounts × 800 files, Docker Desktop, kernel 6.18)

| Scenario | Recall | Precision | Jobs per change | `busy` | Latency p50 / p95 |
|---|---|---|---|---|---|
| steady | 100% | 100% | 1.00 | 0 | 2 ms / 2 ms |
| dedup-stress (50 rewrites of 5 files) | 100% | 100% | 0.30 | 0 | 2 ms / 2 ms |
| burst 5k, Phase 1 sender | 100% | 100% | 0.61 | 120 | 23 ms / 3.1 s |
| **burst 5k, Phase 2 flow control** | 100% | 100% | **0.45** | **0** | 0.1 s / 7.8 s; **planted files in 19 ms and 133 ms** |
| steady + flapping scanner | 100% | 100% | 0.99 | 0 | 2 ms / 2.8 s |
| **incident 50k + scanner outages** (15 s up / 3 s down, queue dropped) | **100%** | **100%** | 0.32 | **0** | 33 s / 72 s (scanner-bound, about 80 s of work); planted `.php` files in **3.5 s and 20 s**, planted `.js` in 61 s |
| crash + scanner outage + restart | **7/7 changes delivered** | | | | |
| burst 5k with the memory cap forced to **300** pending paths (dirty-directory mode) | **100%** | 100% | 0.83 | 0 | 0.7 s / 13 s; planted files in 0.1 s and 11 s |

**About the incident latencies:** the burst creates about 15k genuinely new files. At 200 jobs/s,
the about 7.5k new PHP-like files alone take about 40 s, so a planted `.js` (second risk tier)
waits behind them by design. Also note that "accepted by the scanner" is not "scanned": the
Phase 1 sender showed lower accept-latency only because it pushed 1,000 jobs into the scanner's
FIFO, where they waited just as long, but in an order that could no longer be changed.

**The memory-cap test shows the trade-off at work.** With the queue capped far below the
backlog, nothing was lost. The cost was more duplicate submissions (0.83 jobs per change, up
from 0.45), because a directory rescan resubmits its recently changed files. Latency was also
higher, and rescanned files lose their "new file" priority. This test caught a real bug in my
first version: a rescan whose results didn't fit re-recorded the directory with "now" as its
change time, and the next ctime scan skipped those files (74% recall). Rescans now carry the
original change time.

The p95 for *ordinary* edits went up in the burst (3.1 s to 7.8 s). That is deliberate: they now
wait in our queue behind riskier files, instead of in the scanner's FIFO.

## The strongest objection to this approach

> **"Never-lose" just moves the unboundedness somewhere you aren't watching.**
> `FAN_UNLIMITED_QUEUE` means that if this Python process can't keep up with a filesystem-wide
> flood, events pile up in *unswappable kernel memory*. The ctime catch-up and dirty-directory
> rescans then add I/O exactly when the host is already under attack. On a shared server,
> protecting one tenant this way can degrade all of them.

It is a fair objection, and here is how far I'd go to answer it:
- **Userspace is fast enough.** Filtering is cheap: it ran the 50k-change burst without lag. A
  filesystem-wide mark also means one event stream instead of a million watches.
- **The kernel queue can be capped.** In production I would drop `FAN_UNLIMITED_QUEUE` for a
  bounded queue. The detector already treats `FAN_Q_OVERFLOW` as "rescan from the last good
  read", so a capped queue stays lossless at the cost of a rescan.
- **Rescans should be throttled.** They should run at low I/O priority and be limited to dirty
  directories, not the whole tree. That would be the next step.

The underlying point still stands: under a large enough flood, never-lose *does* cost the host
resources. I accept that cost and make it visible in the logs, rather than letting the system
quietly shed scans.

## What I took from, and rejected in, my AI assistant's output

I built this with Claude Code as a pair programmer.
- **Taken:**
  - the fanotify filesystem-mark design, once I had confirmed root with the Product Owner;
  - the coalescer / sender split;
  - the congestion-window idea for "never overwhelm the scanner";
  - the dirty-directory degradation as a way to stay lossless while bounding memory.
- **Rejected or corrected:**
  - **The first design was inotify-only.** It was reasonable until the Product Owner confirmed
    root and production scale, so I switched the primary backend.
  - **A test result that was wrong at first.** The early "misses" in the flapping-scanner test
    were `chmod +x` on files already made executable by a previous run. That was a flaw in the
    test harness, not the detector. I made the harness reseed every run instead of changing the
    detector to chase it.
  - **A real bug the AI's code had.** It handled only the first flag of a merged fanotify event,
    so a new file in a new directory was missed. A dedicated functional test caught it.
  - **A tempting precision filter.** Ignoring `CLOSE_WRITE` when mtime is unchanged would
    suppress `touch` noise, but it also hides timestomped writes, so I rejected it.
  - **Shortcuts I rejected:** using the reviewer-only oracle anywhere except offline
    self-scoring, and keying priority on the test's `evil_` needle token.
- **How I checked it:** every claim in this note comes from a run of the provided harness or
  from a dedicated test in this repo. None of it is assumed.

## Limits and next steps

- **At-least-once means some duplicate scans** after outages or crashes. That is fine for a
  scanner (the operation is idempotent), but it wastes some capacity.
- **Catch-up after downtime has coarse reasons.** Files found by the ctime scan are submitted as
  `modified` with normal priority. Without statx birth time, the scan can't tell a new file from a
  changed one.
- **The spool is a full snapshot every second.** At very large backlogs an append-only journal
  would cost less.
- **Single scanner connection.** Several scanner instances would need the window split across
  connections.
- **Writes through a long-lived open handle** are seen only when the file is closed.
  **Network filesystems** need a scan-based fallback. **Multiple filesystems** need one mark each.
