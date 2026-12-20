Phase 3 - how much can one detector protect?

My answer: day to day, one detector has plenty of room. A typical server of about 1,000 accounts uses around 3% of one CPU core. What limits it is bursts. My detector can take in roughly 10,000 to 13,000 file events a second on its one core, and the scanner clears 200 jobs a second. Those two numbers decide how big an incident the server can absorb, and how long it takes until everything in it has been scanned. In steady state, CPU would only run out somewhere around 25,000 accounts, far beyond a real server.

Where my numbers come from

I measured my Phase 2 detector on my laptop (Docker Desktop, Linux VM) instead of guessing:

- a relevant file costs about 325 µs of CPU from event to scanner reply, so about 3,000 per second on one core
- a noise event costs about 74 µs, so about 13,500 per second
- each file waiting in the queue takes about 200 bytes of memory
- saving the queue to disk takes 0.5 s for 60k waiting files and 1.4 s for 200k
- walking the tree runs at about 8,000 files a second from a cold disk
- in the 50k-change incident test, the detector kept up with 50,000 events in 5 seconds (about 10,000 a second) without falling behind

It's one Python process, so it effectively gets one core no matter how big the server is.

What I know about a real server

I asked the PO, who said:
- a typical account makes a few hundred relevant changes a day and tens of thousands of noise changes, about 100 to 1
- normal load is fairly steady, around 200 relevant changes per minute across the whole host
- incidents or mass updates can rewrite around 50,000 relevant files within seconds
- after a 50,000-file incident, finishing the scan of every changed file within about 5 minutes is acceptable; longer than that raises the risk

From that, I took 300 relevant and 30,000 noise changes per account per day. 200 a minute is 288,000 a day, and 288,000 / 300 ≈ 1,000 accounts on a typical server. I also assumed about 25,000 files per account, so a typical server has about 25 million files.

Steady state

Per server: 200 relevant changes a minute ≈ 3.3 a second, and about 100 times that in noise ≈ 330 events a second.
CPU: 3.3 × 325 µs + 330 × 74 µs ≈ 1 ms + 24 ms ≈ 25 ms per second, which is about 2.5% of one core.
Scanner: 3.3 jobs a second out of 200 is under 2%.

So steady load isn't what limits me. If I plan to use 70% of a core and scale up the number of accounts, each account costs about 26 µs of CPU a second, so 700,000 / 26 ≈ 26,000 accounts. The scanner would only fill up at about 40,000 accounts. Neither is realistic for one server. Memory isn't close either: at 25 million files I keep about 20 MB of already-executable file paths and a 40 MB queue at most.

Bursts, where the real limits are

A 50,000-change incident in a few seconds is about 10,000 events a second, close to what one core can take in. In my test it kept up, and the 50,000 changes merged into about 15,000 distinct files. The scanner then needs 15,000 / 200 ≈ 75 seconds to get through them. The riskiest files go first, so a new PHP file got scanned within seconds.

That's well inside the PO's 5-minute target. They estimated 250 seconds, assuming every change is scanned. Merging repeat changes is what gets it down to 75. The same target also gives a hard limit: 5 minutes × 200 jobs a second = 60,000 distinct changed files per incident. Past that, the last files get scanned late no matter what the detector does, unless there's more scanner capacity.

Here's what breaks as bursts get bigger, in order:

1. Event intake on one core, at about 10,000 to 13,000 events a second. A burst faster than that, sustained for more than a few seconds, backs up in the kernel queue, and latency goes up for every account. Nothing is lost, but everything slows down.
2. The 5-minute target, at about 60,000 distinct changed files per incident. The scanner gets through 12,000 a minute, so a 100,000-file incident means about 8 minutes before the last low-risk file is scanned. Risky files still go first, so a new web shell is scanned within seconds even then.
3. Saving the queue to disk. Past about 150,000 distinct files waiting, one save takes more than a second, and it slows everything else while it runs. At the 50k→15k ratio I saw, that's an incident of roughly 500,000 changes.
4. Recovery after a crash. Live detection comes back immediately, but the catch-up scan has to look at every file. 25 million files at 8,000 a second is about 50 minutes, maybe 10 to 20 on fast NVMe.

So which resource runs out first? In steady state, none, for any realistic server. In a burst, it's the detector's single core taking in events, at about 10,000 to 13,000 a second. The scanner then decides how long until the whole incident has been scanned. If I had to give one number: one instance comfortably protects a 1,000-account server and its 50,000-change incidents, finishing them in about 75 seconds against a 5-minute target. The limit is an incident of about 60,000 distinct files, or bursts above about 10,000 events a second, whichever comes first. The two are about the same size, which suggests the detector and one scanner are well matched. Beyond that, the next fix is more scanner capacity, not a faster detector.

If an attacker wanted to push me past this

The cheapest way is a noise flood. A tiny PHP script in one account creates and deletes temp files in a loop. It doesn't touch a single .php file, nothing reaches the scanner, and it looks like normal activity. One core on their side can make 50,000 to 100,000 events a second, which is far more than my 13,500. The backlog builds up in the kernel, detection slows down for everyone, and the real web shell dropped a minute later waits behind the flood.

What I'd change:
- Filter noise in the kernel (fanotify ignore marks on cache, session and log folders, or an eBPF filter by extension), so it never reaches Python.
- Give each account an event budget. If an account blows through it, I track it by folder instead of by file and raise an alert. A flood like that is a good sign the account is compromised anyway.
- Cap the kernel queue. An overflow already triggers a rescan, so nothing is lost.
- Replace the full queue save with an append-only log, and move the hot path to Go or Rust. That should be 10 to 50 times faster per event.

The strongest objection

My limits come from a laptop VM and tiny test files, not a production server. A real server's disk, CPU and file sizes could move the event-handling cost by 2 or 3 times either way, and that cost is exactly the number that matters in a burst. The PO's figures are also rough ("a few hundred", "tens of thousands"). Before trusting this, I'd run the detector in count-only mode on a few real servers for a week and measure real event rates and real per-event cost.

What I took from the AI, and what I didn't

I used Claude Code here too. I took its suggestion to measure the detector's real costs before estimating, and that's how I found that saving the queue gets slow, which I would have missed on paper. I also agreed with its point that noise, not relevant files, costs the most CPU.

What I didn't take: its first draft assumed the busiest hour is about 10 times the daily average, and from that concluded CPU would run out at around 2,600 accounts. After the PO told me load is steady with sudden bursts, I threw that out and rebuilt the estimate around bursts, which is where the limits really are. I also didn't use the test data's 4% executable files for real servers, and I've been clear that these are laptop numbers, not server numbers.
