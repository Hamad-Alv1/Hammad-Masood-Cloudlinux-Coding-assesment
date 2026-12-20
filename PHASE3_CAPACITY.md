Phase 3 - how much can one detector protect?

My answer: about 2,500 accounts per server, give or take, so roughly 60 million files. What runs out first isn't memory or the scanner. It's the detector's own CPU, and most of that CPU goes on noise (logs, temp files, sessions) rather than the files we actually care about.

Where my numbers come from

I didn't want to guess the per-event costs, so I measured my Phase 2 detector on my laptop (Docker Desktop, Linux VM):

- a relevant file costs about 325 µs of CPU from event to scanner reply, so one core handles about 3,000 per second
- a noise event costs about 74 µs, so about 13,500 per second
- each file waiting in the queue takes about 200 bytes of memory
- saving the queue to disk: 0.5 s for 60k waiting files, 1.4 s for 200k
- walking the tree: about 8,000 files a second from a cold disk

The detector is one Python process, so it effectively gets one core no matter how big the server is.

What I assumed about a real server

These matter more than anything I measured. I checked the change rates with the PO, who said a typical account makes "a few hundred" relevant changes and "tens of thousands" of noise changes a day, about 100 to 1. That's what I'd assumed:

- each account has about 25,000 files (a WordPress site with plugins and uploads)
- each account makes about 300 relevant changes a day (updates, cached .html pages)
- and about 30,000 noise events a day. fanotify watches the whole filesystem, so I pay for every one of them
- the busiest hour is about 10 times the average, because auto-updates and cron jobs tend to fire together
- I only plan to use 70% of anything, to leave room for bursts

The arithmetic

At peak, one account produces:
300 / 86,400 × 10 ≈ 0.035 relevant changes per second
30,000 / 86,400 × 10 ≈ 3.5 noise events per second

CPU per account: 0.035 × 325 µs + 3.5 × 74 µs ≈ 270 µs every second.
70% of one core is 700,000 µs per second, and 700,000 / 270 ≈ 2,600 accounts.

The scanner handles 200 jobs a second; at 70% that's 140.
140 / 0.035 ≈ 4,000 accounts.

So the CPU runs out first, at around 2,600 accounts, and the scanner follows at around 4,000.

Memory isn't close to a limit. At 2,600 accounts I'd hold about 50 MB for the list of files that are already executable (I keep it to spot a new +x), at most about 40 MB for a full queue, and about 20 MB of folder-path cache. Call it 110 MB. For comparison, inotify would need a watch on every folder: about 6.5 million folders × 1 KB ≈ 6.5 GB of kernel memory. That's the main reason I went with fanotify.

Two weaker spots show up before memory does:

- During a really big incident, saving the queue gets slow. Past about 150,000 waiting files a save takes over a second, and it slows everything else down while it runs. The 50k-change test only queued 15k files, so it was fine there.
- After a crash, live detection comes back right away, but the catch-up scan has to look at every file. 60 million files at 8,000 a second is a couple of hours, or maybe 20 to 40 minutes on fast NVMe. Changes made during the downtime get scanned late. They aren't lost.

How sure am I? The PO confirmed the daily rates are in the right range, so the bigger unknowns now are how spiky the peaks are and how much noise a given server really has. If accounts only make 10,000 noise events a day, the CPU limit moves out to about 7,500 accounts and the scanner becomes the limit at 4,000. So I'd say 2,500 to 4,000 accounts per server.

If an attacker wanted to push me past this

The cheapest way is to flood me with noise. A tiny PHP script in one account creates and deletes temp files in a loop. It doesn't need to touch a single .php file, nothing ever reaches the scanner, and it looks like normal activity. One core on their side can make 50,000 to 100,000 events a second, and I can only handle about 13,500. The backlog builds up in the kernel, everyone's detection slows down, and the real web shell dropped a minute later waits behind the flood.

What I'd change:

- Filter noise in the kernel (fanotify ignore marks on cache, session and log folders, or an eBPF filter by extension), so it never reaches Python.
- Give each account an event budget. An account that blows through it gets tracked by folder instead of by file, and we raise an alert. A flood like that is a good sign the account is compromised anyway.
- Cap the kernel queue. An overflow already triggers a rescan, so nothing is lost.
- Swap the full queue save for an append-only log, and move the hot path to Go or Rust. That should be 10 to 50 times faster per event.

The strongest objection to this

It still rests on rough numbers. The PO confirmed the daily rates are the right order of magnitude, but "a few hundred" and "tens of thousands" can easily be 3× either way, and my 10× peak factor is a guess. If those are off by 3×, so is my answer. I also measured on a laptop with tiny test files, not a production server. Before trusting it, I'd run the detector in count-only mode on a few real servers for a week and redo the sums with real data.

What I took from the AI, and what I didn't

I used Claude Code here too. I took its suggestion to measure the detector before estimating instead of reasoning on paper, and that's how I found the slow queue save, which I would have missed otherwise. I also agreed with its point that noise, not relevant files, sets the CPU limit.

What I didn't take: treating the scanner's 200 jobs a second as the whole answer, because the question is about one detector and its own limit comes first. I also didn't use the test data's 4% executable files for real servers; I used 0.5%. And I've been clear that these are laptop numbers, not server numbers.
