Approach

I use fanotify with a filesystem-wide mark. We have root, and on a host with millions of files that means one mark instead of a watch per directory, no startup walk, and new folders are covered straight away. If fanotify isn't available it falls back to inotify. It's plain Python with no dependencies.

For Phase 2 I changed three things:
- The scanner is never flooded. I limit how many jobs are sitting with the scanner at once, and shrink that limit when it slows down or says "busy". The backlog stays on my side, where I can still reorder it.
- Risky files go first: new PHP files and files that just became executable. Accounts take turns, so one infected account can't push everyone else to the back. Ordinary edits still get a guaranteed share, so nothing waits forever.
- Nothing gets lost. Each file is queued once, however often it changes. Jobs stay tracked until the scanner gives a verdict, and get resent if it goes down. The queue is saved to disk, and after a restart a ctime scan picks up whatever changed while the detector was off.

Results on the provided harness: 50k changes with scanner outages gave 100% recall, 100% precision and zero "busy" replies. A detector crash during an outage lost nothing.

Central trade-off

I picked never-lose over strictly bounded resources. A missed file could be the web shell; a delay can be recovered. The PO also confirmed that duplicate scans are fine. Memory grows with the number of distinct changed files, not with events (50k events became about 15k entries). Past a cap, I track changed folders instead of single files and rescan them later. The price is extra I/O and some duplicates during a big flood.

Strongest objection

Never-lose just moves the cost somewhere else. If my process falls behind, events pile up in kernel memory, and the rescans add disk load exactly when the server is under attack. In production I'd cap the kernel queue (overflow already triggers a rescan) and run rescans at low I/O priority. Under a huge enough flood it still costs the host something, and I think that's the right price.

AI assistant

I built this with Claude Code. I kept its fanotify design, the flow-control idea and the folder-level fallback. I rejected its first inotify-only plan, an mtime filter that would hide back-dated files, and aging rules that made the queue first-in-first-out again. My tests caught three real bugs in its code, including one that dropped recall to 74%, and one test failure that turned out to be a problem in my test setup rather than the detector.

Full details are in detector/RATIONALE.md in the patch.
