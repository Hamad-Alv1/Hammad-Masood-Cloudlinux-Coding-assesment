# Detector rationale (Phase 2)

`run.sh` starts `detector.py`. It's a single Python process with no dependencies; the kernel calls go through ctypes. It watches `$SEED_TREE` and sends relevant changes to `$SCANNER_SOCKET`.

## How it detects changes

I use fanotify with a filesystem-wide mark (`FAN_MARK_FILESYSTEM` with `FAN_REPORT_DFID_NAME`, kernel 5.9+). The PO confirmed we run as root, and the target is thousands of accounts with millions of files. inotify would need a watch on every directory there: minutes of walking the tree at startup, about 1 KB of kernel memory per watch, and a race where files land in a new folder before its watch exists. One fanotify mark avoids all three.

If fanotify isn't available (old kernel, no `CAP_SYS_ADMIN`, overlayfs), the detector falls back to inotify by itself. Both feed the same pipeline. `DETECTOR_BACKEND=inotify` forces the fallback.

Events I act on:
- `CLOSE_WRITE`: the write is finished, so the scanner sees the whole file.
- `CREATE`: to tell `created` apart from `modified`.
- `MOVED_TO`: atomic replaces (write a temp file, then rename it).
- `ATTRIB`: only when the file has just become executable. A plain atime touch is ignored.

fanotify sometimes merges several events for one file into a single record, so I handle every flag in it, in order.

Relevant files are anything ending in `.php .phtml .php5 .phar .inc .htaccess .js .html .htm`, plus any file that gains `+x`. I skip `.log .tmp .swp`, names ending in `~`, and media/CSS.

I considered auditd and eBPF. They'd tell us which process made the change, but they're heavier and harder to run across many kernels. Periodic scanning is too slow to be the main mechanism, so I only use it for recovery.

## What changed for Phase 2

**The scanner is never flooded.** I keep a limit on how many jobs the scanner is holding (sent, but no verdict yet). The limit grows slowly while verdicts come back quickly. It shrinks when the scanner's queue starts to add delay, and halves on a "busy" reply. The point is to keep the scanner's own queue short: once a job is in its queue I can't reorder it, but while it's in mine I can. In the 5k burst, "busy" replies went from 120 to 0 with the same throughput.

**The same file isn't sent over and over.** Each path has at most one pending job, and later changes merge into it. After a file is sent, it waits 1 s before it can be sent again, and the last change in that second is always sent, so the final content gets scanned.

**The important change isn't buried.**
- New PHP-like files and newly executable files go first, then other new or replaced files, then plain edits.
- Within each level, accounts take turns, so one infected account rewriting 20k files can't push another account's new file to the back.
- Jobs waiting more than 30 s get one slot in every five, so ordinary edits can't starve.

My first version let old jobs jump straight to the front. In a long backlog that turned the queue back into first-in-first-out and delayed the planted files to over a minute, so I changed it to a share.

**Nothing is silently lost.**

| What could lose a change | What happens instead |
|---|---|
| Scanner says busy | Requeued with backoff |
| Scanner drops its queue during an outage | Jobs stay tracked until their verdict and are resent after reconnect |
| Kernel event queue overflows | Rescan by ctime from the last good point |
| My own memory limit | Track changed folders instead of files (see below) |
| Detector crashes or restarts | State on disk, plus a catch-up scan |

**Scanner downtime doesn't lose anything.** Detection keeps running while the scanner is down, and changes pile up in the queue. Every second (only if something changed, and at least every 10 s) I save the queue, the jobs waiting for a verdict, and a checkpoint time to `/var/lib/detector`. The write is atomic (temp file + fsync + rename). On restart I put the fanotify mark back first, reload the saved queue, then scan for files whose ctime is newer than the checkpoint. I use ctime because programs can't set it back, unlike mtime.

The PO confirmed that a small local state file is fine as long as it stays light. It's about 100 bytes per pending file, empty when idle, and about 1.5 MB at the peak of the 50k burst.

## The central trade-off

You can't guarantee never losing a change and also keep memory strictly bounded. A big enough attack touches more distinct files than any fixed buffer holds, and the scanner only clears about 200 jobs a second. At that point you either drop work or keep it and pay for it.

I chose never-lose. A missed file might be the web shell, while a delay can be recovered. A design that drops work under load also gives attackers a lever: flood the server until the real payload falls off. The PO confirmed duplicates are acceptable and that a missed malicious file is the worst outcome.

I still keep the growth under control:
- The queue holds one entry per distinct file, not per event. 50k events became about 15k entries.
- Above 200k pending files, I stop tracking single files and record the changed folders instead, then rescan them by ctime when there's room. Memory is then bounded by the number of folders.
- The scanner's load is strictly capped by the limit above. Only my queue grows.

The cost is more duplicate scans, more disk reads and longer waits for low-risk edits during an extreme flood.

## Results

Run on the provided harness: 10 accounts × 800 files, Docker Desktop, kernel 6.18. I used the load generator's oracle offline to score these runs; the detector never reads it.

| Scenario | Recall | Precision | Jobs per change | Busy | Latency p50 / p95 |
|---|---|---|---|---|---|
| Steady | 100% | 100% | 1.00 | 0 | 2 ms / 2 ms |
| Same 5 files rewritten 50 times | 100% | 100% | 0.30 | 0 | 2 ms / 2 ms |
| 5k burst, Phase 1 code | 100% | 100% | 0.61 | 120 | 23 ms / 3.1 s |
| 5k burst, Phase 2 code | 100% | 100% | 0.45 | 0 | 0.1 s / 7.8 s |
| 5k burst, memory limit forced to 300 | 100% | 100% | 0.83 | 0 | 0.7 s / 13 s |
| 50k incident with scanner outages | 100% | 100% | 0.32 | 0 | 33 s / 72 s |
| Detector killed during a scanner outage | all changes delivered | | | | |

Notes on these numbers:
- The 50k incident creates about 15k new files. At 200 jobs a second that's around 80 s of work no matter what the detector does. The planted PHP files got through in 3.5 s and 20 s; a planted `.js` file took 61 s because new PHP files rank above it.
- Ordinary edits wait longer in Phase 2 (p95 went from 3.1 s to 7.8 s in the 5k burst). That's intended: they now queue on my side behind riskier files instead of in the scanner.
- The memory-limit test caught a real bug. When a folder rescan didn't fit, I re-recorded the folder with the current time, so the next scan skipped those files and recall fell to 74%. Rescans now keep the original change time.

## The strongest objection

"Never-lose just moves the cost somewhere you aren't looking." I use fanotify's unlimited queue. If my process falls behind, events build up in kernel memory that can't be swapped out. The catch-up and folder rescans also add disk load exactly when the server is under attack. On a shared server, protecting one customer that way could slow down all of them.

That's fair. In production I'd cap the kernel queue; an overflow already triggers a rescan, so nothing would be lost. I'd also run rescans at low I/O priority. In my tests Python kept up with the 50k burst without falling behind. Still, a big enough flood will cost the host something. I think that's the right price, and the logs make it visible instead of hiding it.

## What I took from my AI assistant, and what I rejected

I built this with Claude Code.

I kept:
- the fanotify design, once the PO confirmed root and scale;
- the split between the queue and the sender;
- the idea of a growing and shrinking send limit;
- falling back to folder tracking when memory runs low.

I rejected or corrected:
- its first inotify-only plan;
- an mtime filter for `touch` noise, because it would also hide files with back-dated timestamps;
- aging that let old jobs jump the whole queue;
- any use of the oracle or the test's `evil_` file names inside the detector.

My tests caught three real bugs in its code: merged fanotify events (a new file in a new folder was missed), a stale folder-path cache after renames, and the rescan timing bug above. One early "miss" turned out to be my test setup reusing files that were already executable, so I fixed the harness, not the detector.

## Known limits

- Some files get scanned twice after outages or restarts.
- The catch-up scan can't tell new files from edited ones, so it sends them all as `modified` at normal priority.
- The state file is rewritten whole each time; with very large backlogs an append-only log would be cheaper.
- There's one connection to one scanner.
- Files kept open for writing are only seen when they're closed.
- Network filesystems need a scan-based fallback, and each extra filesystem needs its own mark.
