Phase 3 - how much can one detector protect?

Short version: normal days aren't the problem, bursts are. A typical server of around 1,000 accounts barely registers, at about 2.5% of one CPU core. The real limit is an incident of about 60,000 distinct changed files, or a burst faster than about 10,000 events a second. Past that, either the detector can't keep up or the scanner can't finish within the 5 minutes the PO said is acceptable.

What I measured

I didn't want to guess the costs, so I timed my Phase 2 detector on my laptop (Docker Desktop, Linux VM). A relevant file takes about 325 µs of CPU from the moment it changes until the scanner answers. A noise event like a log write takes about 74 µs. So one core handles roughly 3,000 relevant files or 13,500 noise events a second. Each file waiting in the queue takes about 200 bytes. Saving the queue to disk takes half a second at 60,000 waiting files and 1.4 seconds at 200,000. Walking the tree runs at about 8,000 files a second from a cold disk. In the 50,000-change incident test from Phase 2, the detector kept up with about 10,000 events a second.

The detector is a single Python process, so in practice it gets one core however big the server is.

What the PO told me

I asked about real traffic. A typical account makes a few hundred relevant changes a day and tens of thousands of noise changes, roughly 100 to 1. Across a whole host it's fairly steady at about 200 relevant changes a minute. An incident or a mass update can rewrite around 50,000 files in a few seconds. After one of those, finishing the scan of everything within about 5 minutes is fine; longer than that starts to be a risk.

200 a minute is 288,000 a day. At about 300 per account, that's a server of roughly 1,000 accounts. I've assumed about 25,000 files per account, so about 25 million files.

Normal days

200 relevant changes a minute is 3.3 a second, plus about 330 noise events a second.
CPU: 3.3 × 325 µs + 330 × 74 µs ≈ 25 ms every second, about 2.5% of a core.
Scanner: 3.3 jobs a second out of 200, under 2%.

You could pile a lot more accounts on before steady load became a problem: about 26,000 before I'd hit 70% of a core, and about 40,000 before the scanner filled up. Memory doesn't come close either. 25 million files means about 20 MB to remember which files are already executable and at most 40 MB for a full queue.

Bursts

This is where it gets tight. A 50,000-change incident in 5 seconds is about 10,000 events a second, right around what one core can take in. In my test it kept up, and because many of those changes hit the same files, they collapsed into about 15,000 jobs. At 200 a second the scanner finished them in about 75 seconds. That's well under the PO's 5 minutes; their estimate was 250 seconds because it assumed every change gets scanned. Risky files go first, so a new PHP file was scanned within seconds.

The 5-minute target also gives a hard ceiling: 5 minutes × 200 a second = 60,000 distinct files. A bigger incident than that will finish late no matter how good the detector is, though the riskiest files still go first.

As incidents grow, this is the order things break in:

1. The detector stops keeping up at about 10,000 to 13,000 events a second. Events wait in the kernel, and everyone's detection gets slower. Nothing is lost.
2. Above about 60,000 distinct files, the scanner can't finish inside 5 minutes. A 100,000-file incident takes about 8.
3. Above about 150,000 waiting files, saving the queue to disk takes over a second and starts dragging everything else down.
4. After a crash, the catch-up scan has to look at all 25 million files. That's about 50 minutes on a cold disk, maybe 10 to 20 on fast NVMe. Live detection is back right away; only changes made during the downtime wait.

The first two limits are about the same size, which tells me the detector and a single scanner are reasonably matched. If you need to handle bigger incidents, I'd add scanner capacity first, not tune the detector.

If an attacker wanted to push me over

The cheapest way doesn't involve malware at all. Run a small PHP script in one account that creates and deletes temp files in a loop. Nothing reaches the scanner and it looks like normal activity, but one core on their side can make 50,000 to 100,000 events a second, while I can handle about 13,500. The backlog builds up in the kernel, detection slows down for every account, and the real web shell they drop a minute later sits behind the flood.

What I'd change:

- Filter noise in the kernel, with fanotify ignore marks on cache, session and log folders, or an eBPF filter by extension. That way it never reaches Python.
- Give every account an event budget. If one goes over, track it by folder instead of by file and raise an alert. That kind of flood usually means the account is already compromised.
- Cap the kernel queue. An overflow already triggers a rescan, so nothing is lost.
- Replace the full queue save with an append-only log, and move the hot path to Go or Rust, which should be 10 to 50 times faster.

The strongest objection

My per-event costs come from a laptop VM and tiny test files, not a real server. Real disks, CPUs and file sizes could move them 2 or 3 times either way, and in a burst that cost is the number that matters most. The PO's figures are rough too. Before trusting any of this, I'd run the detector in count-only mode on a few real servers for a week and measure.

What I took from the AI, and what I didn't

I worked with Claude Code. It suggested measuring the detector before estimating, and I'm glad it did: that's how I found that saving the queue slows down at large backlogs, which I'd have missed on paper. I also agreed with its point that noise costs more CPU than the files we care about.

Its first draft assumed the busiest hour was 10 times the daily average and landed on about 2,600 accounts. Once the PO explained that load is steady with sudden bursts, I threw that out and rebuilt the estimate around bursts and the 5-minute target. I also didn't carry over the test data's 4% executable files to real servers, and I've kept it clear that these are laptop numbers.
