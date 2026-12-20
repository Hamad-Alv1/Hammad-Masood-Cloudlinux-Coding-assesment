Phase 3: capacity estimate for one detector instance on one host

Short answer

One instance can realistically protect about 2,500 accounts (roughly 60 million files). The first thing to run out is not memory or the scanner. It is the detector's single CPU core, and most of that core goes on noise events, not on the files we care about. The scanner (200 jobs/s) runs out next, at about 4,000 accounts. During a big incident, the state file is the first thing to hurt.

What I measured (not guessed)

I ran the Phase 2 detector against 60k-file workloads on my machine (Docker Desktop, Linux 6.18 VM, laptop CPU):
- A relevant file costs about 325 µs of detector CPU from event to scanner reply (19.5 CPU-seconds for 60,000 files). That's about 3,000 relevant files/s on one core.
- A noise event (a .log or .tmp write) costs about 74 µs (6.2 s for 83,600 events). That's about 13,500 events/s on one core.
- Each queued file uses about 205 bytes of memory (12 MB for 60,000), and about 100 bytes in the state file.
- Writing the state file: 7 MB in 0.47 s for 60k queued files, and 24 MB in 1.4 s for 200k.
- Walking the tree and stat'ing files: about 8,000 files/s cold, about 95,000/s warm.

The detector is one Python process, so in practice it gets one core (the GIL), however many cores the server has.

Assumptions about a real shared host

These are my estimates, and the answer depends on them most:
- One /home filesystem. 25,000 files and 2,500 folders per account (WordPress core, plugins, uploads).
- Relevant changes: about 300 per account per day on average (plugin and theme updates, cache .html files).
- Noise events: about 30,000 per account per day (error logs, sessions, cache temp files, image uploads). fanotify watches the whole filesystem, so the detector sees and pays for all of them.
- Peak is 10 times the average. WordPress auto-updates and cron jobs tend to fire at the same times across sites.
- I only plan to use 70% of any resource, to leave room for bursts.

Arithmetic

Per account at peak:
- relevant: 300 / 86,400 s × 10 = 0.035 changes/s
- noise: 30,000 / 86,400 s × 10 = 3.5 events/s

Detector CPU per account at peak: 0.035 × 325 µs + 3.5 × 74 µs = 11 + 257 ≈ 270 µs of CPU per second.
Budget: 70% of one core = 700,000 µs per second.
700,000 / 270 ≈ 2,600 accounts. That is the first limit.

Scanner: 70% of 200 jobs/s = 140 jobs/s.
140 / 0.035 ≈ 4,000 accounts. That is the second limit.

Memory at 2,600 accounts (65M files):
- files that are already executable (I keep this list to spot a new +x): about 0.5% of 65M = 325k paths × about 150 B ≈ 50 MB
- queue at its cap: 200k × 205 B ≈ 41 MB
- folder-path cache: up to 100k entries ≈ 20 MB

About 110 MB in total, so memory is not the limit. fanotify itself needs no per-folder kernel memory. inotify would need about 1 KB per folder: 6.5M folders ≈ 6.5 GB of kernel memory, which is why I didn't use it.

State file during an incident: the whole queue is rewritten when it changes. Past about 150k queued files a write takes over a second, and while it runs it holds the GIL, which slows event handling. The 50k-change incident only queued about 15k files, about 0.1 s per write. A bigger incident would hit this limit before memory.

Recovery after a crash: live detection resumes immediately, because the mark goes on first. But the catch-up scan has to stat every file. 65M files at 8,000/s cold is about 2.3 hours; on fast NVMe maybe 20 to 40 minutes. Changes made while the detector was down get scanned late, not lost. That delay grows with the number of files, not the number of changes.

Which resource runs out first, in order

1. The detector's one CPU core, used up by noise events at about 13,500 events/s: about 2,600 accounts.
2. The scanner at 200 jobs/s: about 4,000 accounts.
3. During incidents, the state-file rewrite once more than about 150k distinct files are queued.
4. Time to recover after a crash, which grows with file count (hours at 60M+ files).
Memory and kernel watches are not a problem with fanotify.

How sensitive this is: the noise rate matters most. At 10,000 noise events per account per day, the CPU limit moves to about 7,500 accounts, and the scanner becomes the first limit at about 4,000. So the realistic range is about 2,500 to 4,000 accounts per instance.

Optional: how an attacker would push me past the limit

The cheapest attack is a noise flood. A small PHP script in one account writes and deletes tiny .tmp or .log files in a loop. It needs no relevant files, never reaches the scanner, and looks like normal activity. One attacker core can produce 50,000 to 100,000 events/s, but my detector handles about 13,500/s. Events pile up in the kernel (I use fanotify's unlimited queue), kernel memory grows, and detection slows down for every account on the server. The real web shell, dropped a minute later, sits behind the flood.

A second option is creating a million tiny distinct .php files. Fairness between accounts protects other accounts' files in the queue. But the state file gets huge, and its rewrites slow everything down.

What I would change:
- Filter noise in the kernel. Put fanotify ignore marks on cache, session and log folders (FAN_MARK_IGNORE, kernel 6.0+), or filter by file extension in eBPF, so noise never reaches Python.
- Give each account an event budget. If an account goes over it, track that account by folder instead of by file and raise an alert. A flood like that is itself a sign the account is compromised.
- Cap the kernel queue. Overflow already triggers a rescan, so nothing is lost, and memory stays bounded.
- Replace the full state-file rewrite with an append-only log.
- Move the hot path out of Python, or run one process per filesystem. A Go or Rust version would likely be 10 to 50 times faster per event.

Strongest objection to this estimate

Most of this is assumptions. I measured the detector's costs, but not real customer workloads: the 300 relevant and 30,000 noise events per account per day are my guesses, and a 3x error moves the answer by 3x. I also measured on a laptop VM with tiny synthetic files, not a production server. Before trusting the number I'd run the detector in count-only mode on a few real hosts for a week, record events per account, and redo the arithmetic.

What I took from my AI assistant, and what I rejected

I took its suggestion to measure the detector's real costs before estimating, instead of reasoning from guessed per-event costs. That measurement found the state-file problem, which I wouldn't have spotted on paper. I also took its point that noise events, not relevant files, set the CPU limit.

I rejected treating the scanner's 200 jobs/s as the whole answer. The question is about one detector instance, and its own limit comes first. I didn't use the test seed's 4% executable-file ratio for real hosts; I used 0.5%. I also didn't take the benchmark numbers as server numbers: they come from a laptop VM, and I say so above.
