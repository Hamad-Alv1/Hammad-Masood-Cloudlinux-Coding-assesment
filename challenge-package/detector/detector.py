#!/usr/bin/env python3
"""
Real-time file-change detector -> scanner submitter.

Watches $SEED_TREE with Linux inotify (via ctypes, stdlib only) and submits relevant changes
as NDJSON jobs to the scanner's UNIX socket ($SCANNER_SOCKET).

Pipeline (one process, three threads):

  inotify reader ──> Filter ──> Coalescer (dedup + priority) ──> Sender ──> scanner socket
        │                                         ▲                 │
        └── on IN_Q_OVERFLOW: rescan by ctime ────┘                 └── acks/verdicts reader
                                                                       (busy -> retry,
                                                                        disconnect -> resubmit)

See RATIONALE.md (next to this file) for why, trade-offs and limits.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import heapq
import json
import os
import select
import signal
import socket
import stat
import struct
import sys
import threading
import time

# --------------------------------------------------------------------------- #
#  Configuration (env vars; sensible defaults)
# --------------------------------------------------------------------------- #
SEED_TREE = os.environ.get("SEED_TREE", "/work/home")
SCANNER_SOCKET = os.environ.get("SCANNER_SOCKET", "/work/run/scanner/intake.sock")
# A path that was just submitted is not resubmitted sooner than this (trailing-edge coalesce:
# the LAST write inside the window is always submitted, so the final content gets scanned).
DEDUP_WINDOW = float(os.environ.get("DETECTOR_DEDUP_WINDOW", "1.0"))
# Anti-starvation: jobs that have waited longer than MAX_WAIT get a guaranteed share of the
# scanner (1 in AGING_SHARE submissions), so low-risk edits always progress while risky files
# keep the rest. (Absolute precedence for aged jobs would degrade a long backlog into FIFO.)
MAX_WAIT = float(os.environ.get("DETECTOR_MAX_WAIT", "30"))
AGING_SHARE = int(os.environ.get("DETECTOR_AGING_SHARE", "5"))
# Flow control (see Sender): window = jobs handed to the scanner and not yet verdicted.
WIN_INIT = float(os.environ.get("DETECTOR_WINDOW_INIT", "32"))
WIN_MIN = float(os.environ.get("DETECTOR_WINDOW_MIN", "4"))
WIN_MAX = float(os.environ.get("DETECTOR_WINDOW_MAX", "512"))
# Extra queueing delay we allow inside the scanner before shrinking the window. Keeping the
# scanner's own FIFO short keeps the backlog in OUR priority queue, where it can be reordered.
QUEUE_DELAY_TARGET = float(os.environ.get("DETECTOR_QUEUE_DELAY_TARGET", "0.25"))
VERDICT_TIMEOUT = float(os.environ.get("DETECTOR_VERDICT_TIMEOUT", "30"))
# Durability + bounded memory
STATE_DIR = os.environ.get("DETECTOR_STATE_DIR", "/var/lib/detector")
SNAPSHOT_INTERVAL = float(os.environ.get("DETECTOR_SNAPSHOT_INTERVAL", "1.0"))
# Above this many distinct pending files, new changes are tracked per DIRECTORY instead of per
# file ("dirty dirs", re-scanned by ctime once the backlog drains): memory stays bounded by the
# number of directories, and nothing is dropped. Cost: extra scan I/O + coarser priority.
MAX_PENDING = int(os.environ.get("DETECTOR_MAX_PENDING", "200000"))
LOG_INTERVAL = float(os.environ.get("DETECTOR_LOG_INTERVAL", "5"))
VERBOSE = os.environ.get("DETECTOR_VERBOSE", "") not in ("", "0")

RELEVANT_SUFFIXES = (".php", ".phtml", ".php5", ".phar", ".inc", ".htaccess",
                     ".js", ".html", ".htm")
NOISE_SUFFIXES = (".log", ".tmp", ".swp", ".swx", "~")
# Risky extensions: a brand-new one of these (e.g. a PHP file appearing in uploads/) is the
# classic web-shell drop, so it jumps the queue when the scanner is saturated.
EXEC_SUFFIXES = (".php", ".phtml", ".php5", ".phar", ".inc", ".htaccess")

PRIO_URGENT, PRIO_HIGH, PRIO_NORMAL = 0, 1, 2


_LOG_LOCK = threading.Lock()


def log(msg: str) -> None:
    with _LOG_LOCK:
        print(f"[detector] {time.strftime('%H:%M:%S')} {msg}", file=sys.stderr, flush=True)


def is_relevant_name(name: str) -> bool:
    n = name.lower()
    if n.endswith(NOISE_SUFFIXES) or n.startswith(".#"):      # editor swap / lock files
        return False
    return n.endswith(RELEVANT_SUFFIXES)


def priority_for(path: str, reason: str) -> int:
    if reason in ("created", "chmod-x"):
        return PRIO_URGENT if (reason == "chmod-x" or path.lower().endswith(EXEC_SUFFIXES)) \
            else PRIO_HIGH
    if reason == "replaced":
        return PRIO_HIGH
    return PRIO_NORMAL


# --------------------------------------------------------------------------- #
#  inotify via ctypes
# --------------------------------------------------------------------------- #
IN_MODIFY, IN_ATTRIB, IN_CLOSE_WRITE = 0x2, 0x4, 0x8
IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE = 0x40, 0x80, 0x100
IN_DELETE, IN_DELETE_SELF, IN_MOVE_SELF = 0x200, 0x400, 0x800
IN_Q_OVERFLOW, IN_IGNORED = 0x4000, 0x8000
IN_ONLYDIR, IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_ISDIR = 0x01000000, 0x02000000, 0x04000000, 0x40000000
IN_NONBLOCK, IN_CLOEXEC = 0o4000, 0o2000000

WATCH_MASK = (IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_CREATE | IN_ATTRIB |
              IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF |
              IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK)
_EV = struct.Struct("iIII")


class Inotify:
    def __init__(self):
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        self._add = libc.inotify_add_watch
        self._add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._rm = libc.inotify_rm_watch
        self._rm.argtypes = [ctypes.c_int, ctypes.c_int]
        self.fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")

    def add_watch(self, path: str) -> int:
        wd = self._add(self.fd, os.fsencode(path), WATCH_MASK)
        if wd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e), path)
        return wd

    def read_events(self, timeout: float):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return []
        try:
            buf = os.read(self.fd, 1 << 20)
        except BlockingIOError:
            return []
        out, i = [], 0
        while i + _EV.size <= len(buf):
            wd, mask, cookie, ln = _EV.unpack_from(buf, i)
            i += _EV.size
            name = buf[i:i + ln].rstrip(b"\0")
            i += ln
            out.append((wd, mask, cookie, os.fsdecode(name)))
        return out


def raise_inotify_limits() -> None:
    """Best-effort: bigger kernel queue + more watches (needs root; harmless otherwise)."""
    for knob, want in (("max_queued_events", 1 << 20), ("max_user_watches", 1 << 21)):
        p = f"/proc/sys/fs/inotify/{knob}"
        try:
            cur = int(open(p).read())
            if cur < want:
                with open(p, "w") as fh:
                    fh.write(str(want))
                log(f"raised fs.inotify.{knob} {cur} -> {want}")
        except OSError:
            pass


def scan_for_changes(co, top: str, since: float, recursive: bool = True) -> int:
    """Submit relevant (or executable) files under top whose ctime >= since.

    ctime cannot be set from userspace, so back-dated mtimes (timestomping) don't hide a change.
    Used for overflow recovery, restart catch-up and dirty-directory drains.

    Jobs carry the ORIGINAL change-window start as observed_at: if the queue is still full they
    are re-recorded as dirty dirs with that time, so the next drain uses the same `since`
    (stamping them with "now" would make the next ctime scan skip them)."""
    obs = since + 2.0
    n, stack = 0, [top]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for ent in it:
                try:
                    if ent.is_dir(follow_symlinks=False):
                        if recursive:
                            stack.append(ent.path)
                        continue
                    if not ent.is_file(follow_symlinks=False):
                        continue
                    st = ent.stat(follow_symlinks=False)
                    if st.st_ctime < since:
                        continue
                    if is_relevant_name(ent.name):
                        co.add(ent.path, "modified", obs); n += 1
                    elif st.st_mode & 0o111:
                        co.add(ent.path, "chmod-x", obs); n += 1
                except OSError:
                    pass
    return n


# --------------------------------------------------------------------------- #
#  Coalescer: dedup + trailing-edge debounce + priority
# --------------------------------------------------------------------------- #
class Coalescer:
    """Holds at most ONE pending job per path.

    - A path already pending absorbs new changes (dedup) and keeps its earliest observed_at.
    - A path submitted < DEDUP_WINDOW ago is scheduled for last_sent + window (trailing edge),
      so bursts of rewrites become ~1 job/window/path but the final content is still scanned.
    - Ready jobs leave in priority order (new PHP / +x first). Within a priority, accounts are
      served FAIRLY (start-time fair queueing on a per-account virtual clock): an account
      rewriting 20k files cannot push another account's single new file to the back.
    """

    def __init__(self, window: float, account_of=lambda p: ""):
        self.window = window
        self.account_of = account_of
        self.vtime = 0.0                        # virtual time = rank of the last job served
        self.acct_last: dict[str, float] = {}   # account -> rank of its last enqueued job
        self.cv = threading.Condition()
        self.pending: dict[str, dict] = {}      # path -> job
        self.timers: list = []                  # (due, seq, path) not yet ready
        self.ready: list = []                   # (prio, rank, observed_at, seq, path)
        self.fifo: list = []                    # (observed_at, seq, path) for aging
        self.last_sent: dict[str, float] = {}
        self.dirty_dirs: dict[str, float] = {}  # dir -> earliest change time (overflow mode)
        self._seq = 0
        self._takes = 0
        self.closed = False

    def add(self, path: str, reason: str, observed_at: float, delay: float = 0.0) -> None:
        with self.cv:
            job = self.pending.get(path)
            prio = priority_for(path, reason)
            if job is not None:                 # already queued: merge
                if prio < job["prio"]:
                    job["prio"], job["reason"] = prio, reason
                job["observed_at"] = min(job["observed_at"], observed_at)
                return
            if len(self.pending) >= MAX_PENDING:
                # memory bound reached: degrade to per-directory tracking, never drop
                d = os.path.dirname(path)
                self.dirty_dirs[d] = min(self.dirty_dirs.get(d, observed_at), observed_at)
                return
            now = time.time()
            due = max(now + delay, self.last_sent.get(path, 0.0) + self.window)
            self._seq += 1
            acct = self.account_of(path)
            rank = max(self.vtime, self.acct_last.get(acct, 0.0)) + 1.0
            self.acct_last[acct] = rank
            self.pending[path] = {"path": path, "reason": reason, "observed_at": observed_at,
                                  "prio": prio, "seq": self._seq, "rank": rank}
            if due <= now:
                self._make_ready(prio, rank, observed_at, self._seq, path)
            else:
                heapq.heappush(self.timers, (due, self._seq, path))
            self.cv.notify()

    def take(self, timeout: float):
        """Pop the next ready job (or None on timeout)."""
        deadline = time.time() + timeout
        with self.cv:
            while True:
                now = time.time()
                while self.timers and self.timers[0][0] <= now:
                    _, seq, path = heapq.heappop(self.timers)
                    job = self.pending.get(path)
                    if job and job["seq"] == seq:
                        self._make_ready(job["prio"], job["rank"], job["observed_at"], seq, path)
                # aging: every AGING_SHARE-th take goes to the oldest job if it waited MAX_WAIT
                self._takes += 1
                while self.fifo and self._takes % AGING_SHARE == 0:
                    obs, seq, path = self.fifo[0]
                    job = self.pending.get(path)
                    if not job or job["seq"] != seq:
                        heapq.heappop(self.fifo)
                        continue
                    if now - obs >= MAX_WAIT:
                        heapq.heappop(self.fifo)
                        del self.pending[path]
                        self.vtime = max(self.vtime, job["rank"])
                        self.last_sent[path] = now
                        return job
                    break
                while self.ready:
                    prio, _, _, seq, path = heapq.heappop(self.ready)
                    job = self.pending.get(path)
                    if job and job["seq"] == seq:
                        # the job may have been upgraded after it became ready
                        if job["prio"] < prio:
                            heapq.heappush(self.ready, (job["prio"], job["rank"],
                                                        job["observed_at"], seq, path))
                            continue
                        del self.pending[path]
                        self.vtime = max(self.vtime, job["rank"])
                        self.last_sent[path] = now
                        return job
                if self.closed or now >= deadline:
                    return None
                wait = deadline - now
                if self.timers:
                    wait = min(wait, max(0.001, self.timers[0][0] - now))
                self.cv.wait(wait)

    def _make_ready(self, prio: int, rank: float, observed_at: float, seq: int, path: str) -> None:
        heapq.heappush(self.ready, (prio, rank, observed_at, seq, path))
        heapq.heappush(self.fifo, (observed_at, seq, path))

    def take_dirty(self, max_dirs: int) -> list:
        """Hand out dirty dirs to re-scan once the backlog has room again."""
        with self.cv:
            if not self.dirty_dirs or len(self.pending) > MAX_PENDING // 2:
                return []
            out = []
            for d in list(self.dirty_dirs)[:max_dirs]:
                out.append((d, self.dirty_dirs.pop(d)))
            return out

    def snapshot(self) -> tuple[list, dict]:
        with self.cv:
            jobs = [{"path": j["path"], "reason": j["reason"], "observed_at": j["observed_at"]}
                    for j in self.pending.values()]
            return jobs, dict(self.dirty_dirs)

    def depth(self) -> int:
        with self.cv:
            return len(self.pending)

    def prune(self) -> None:
        cutoff = time.time() - self.window
        with self.cv:
            self.last_sent = {p: t for p, t in self.last_sent.items() if t > cutoff}
            if len(self.fifo) > 4 * len(self.pending) + 1024:
                self.fifo = [e for e in self.fifo
                             if self.pending.get(e[2], {}).get("seq") == e[1]]
                heapq.heapify(self.fifo)


# --------------------------------------------------------------------------- #
#  Sender: socket client with backpressure + at-least-once delivery
# --------------------------------------------------------------------------- #
class Sender:
    """Keeps one connection to the scanner and never overwhelms it.

    - inflight:    sent, awaiting ack
    - outstanding: accepted, awaiting a verdict (if the scanner drops while these are queued
                   on its side, they are resubmitted -> at-least-once, nothing silently lost)

    Flow control is a congestion window over inflight + outstanding (credit-based, like TCP):
      * verdict arrives with low queueing delay  -> window += 1/window   (additive increase)
      * queueing delay above QUEUE_DELAY_TARGET  -> window *= 0.9        (delay-based decrease)
      * "busy" ack                               -> window *= 0.5 + pause (multiplicative)
    Queueing delay = verdict RTT minus the recent minimum RTT, so a scanner with a fixed
    verdict latency is not mistaken for congestion. The window self-clocks to the scanner's real
    throughput, so "busy" should be rare, and the backlog waits in our priority queue.
    """

    def __init__(self, path: str, coalescer: Coalescer, stats: dict):
        self.path = path
        self.co = coalescer
        self.stats = stats
        self.lock = threading.Condition()
        self.inflight: dict[str, list] = {}
        self.outstanding: dict[str, dict] = {}
        self.sock: socket.socket | None = None
        self.gen = 0                    # connection generation
        self.backoff = 0.0
        self.pause_until = 0.0
        self.stop = False
        self.reconnect_delay = 0.1     # grows while the scanner keeps dropping us right away
        self.cwnd = WIN_INIT
        self.last_cut = 0.0
        self.min_rtt = float("inf")    # min verdict RTT in the current period
        self.base_rtt = float("inf")   # min verdict RTT of the previous period (baseline)
        self.rtt_period_start = time.time()
        self.connected_at = 0.0
        self.down_since = 0.0

    # -- connection management -- #
    def _connect(self) -> None:
        delay = self.reconnect_delay
        if delay > 0.1:
            time.sleep(delay)
        while not self.stop:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(self.path)
                with self.lock:
                    self.sock = s
                    self.gen += 1
                    gen = self.gen
                self.connected_at = time.time()
                threading.Thread(target=self._reader, args=(s, gen), daemon=True).start()
                if self.down_since == 0.0 or VERBOSE:
                    log(f"connected to scanner {self.path}")
                return
            except OSError as e:
                if delay >= 1.6 and VERBOSE:
                    log(f"scanner not reachable ({e.strerror}); retrying")
                time.sleep(delay)
                delay = min(delay * 2, 2.0)

    def _drop(self, gen: int, why: str) -> None:
        """Connection lost: everything not yet verdicted goes back to the queue."""
        with self.lock:
            if gen != self.gen or self.sock is None:
                return
            with_s = self.sock
            self.sock = None
            requeue = [j for jobs in self.inflight.values() for j in jobs] + \
                      list(self.outstanding.values())
            self.inflight.clear()
            self.outstanding.clear()
            self.lock.notify_all()
        try:
            with_s.close()
        except OSError:
            pass
        for j in requeue:
            self.co.add(j["path"], j["reason"], j["observed_at"], delay=0.2)
        self.stats["resubmitted"] += len(requeue)
        # flapping scanner (accepts then drops at once): back off instead of spinning
        short = time.time() - self.connected_at < 1.0
        self.reconnect_delay = min(self.reconnect_delay * 2, 2.0) if short else 0.1
        if self.down_since == 0.0:
            self.down_since = time.time()
            log(f"scanner connection lost ({why}); requeued {len(requeue)} job(s)")
        elif requeue:
            log(f"requeued {len(requeue)} job(s) after another disconnect")

    # -- inbound: acks + verdicts -- #
    def _reader(self, s: socket.socket, gen: int) -> None:
        buf = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        self._on_msg(json.loads(line))
        except (OSError, ValueError):
            pass
        self._drop(gen, "closed by scanner")

    def _on_msg(self, msg: dict) -> None:
        path = msg.get("path")
        if "verdict" in msg:
            now = time.time()
            with self.lock:
                job = self.outstanding.pop(path, None)
                if job is not None:
                    self._on_rtt(now - job["acc_at"], now)
                self.lock.notify_all()
            self.stats["verdicts"] += 1
            if msg["verdict"] != "clean":
                self.stats["malicious"] += 1
                log(f"VERDICT {msg['verdict']}: {path}")
            return
        with self.lock:
            jobs = self.inflight.get(path)
            job = jobs.pop(0) if jobs else None
            if jobs == []:
                self.inflight.pop(path, None)
            self.lock.notify_all()
        if job is None:
            return
        if msg.get("accepted"):
            self.stats["accepted"] += 1
            if self.down_since:
                log(f"scanner back: first job accepted after {time.time() - self.down_since:.1f}s")
                self.down_since = 0.0
                self.reconnect_delay = 0.1
            with self.lock:
                job["acc_at"] = time.time()
                self.outstanding[path] = job
                self.backoff = 0.0
        elif msg.get("reason") == "busy":
            self.stats["busy"] += 1
            with self.lock:
                now = time.time()
                if now - self.last_cut > 0.1:                # one cut per congestion episode
                    self.cwnd = max(WIN_MIN, self.cwnd * 0.5)
                    self.last_cut = now
                self.backoff = min(max(self.backoff * 2, 0.05), 1.0)
                self.pause_until = now + self.backoff
            self.co.add(job["path"], job["reason"], job["observed_at"], delay=self.backoff)
        else:
            self.stats["rejected"] += 1
            log(f"scanner rejected job: {msg}")

    def _on_rtt(self, rtt: float, now: float) -> None:
        """Window update on each verdict (caller holds the lock)."""
        if now - self.rtt_period_start > 10.0:               # refresh the baseline every 10s
            self.base_rtt = self.min_rtt if self.min_rtt != float("inf") else self.base_rtt
            self.min_rtt = float("inf")
            self.rtt_period_start = now
        self.min_rtt = min(self.min_rtt, rtt)
        base = min(self.base_rtt, self.min_rtt)
        if rtt - base > QUEUE_DELAY_TARGET:
            if now - self.last_cut > QUEUE_DELAY_TARGET:
                self.cwnd = max(WIN_MIN, self.cwnd * 0.9)
                self.last_cut = now
        else:
            self.cwnd = min(WIN_MAX, self.cwnd + 1.0 / self.cwnd)

    def _expire_outstanding(self, now: float) -> None:
        """A scanner that never verdicts must not pin the window shut (caller holds lock)."""
        old = [p for p, j in self.outstanding.items() if now - j["acc_at"] > VERDICT_TIMEOUT]
        for p in old:
            del self.outstanding[p]
        if old:
            self.stats["verdict_timeouts"] += len(old)

    def snapshot(self) -> list:
        """Jobs handed to the scanner but not yet verdicted (must survive a restart)."""
        with self.lock:
            jobs = [j for js in self.inflight.values() for j in js] + list(self.outstanding.values())
            return [{"path": j["path"], "reason": j["reason"], "observed_at": j["observed_at"]}
                    for j in jobs]

    def in_window(self) -> int:
        return sum(map(len, self.inflight.values())) + len(self.outstanding)

    # -- outbound loop -- #
    def run(self) -> None:
        self._connect()
        while not self.stop:
            with self.lock:
                while not self.stop and (self.in_window() >= int(self.cwnd)
                                         or time.time() < self.pause_until):
                    self._expire_outstanding(time.time())
                    self.lock.wait(max(0.005, min(0.5, self.pause_until - time.time())))
                sock, gen = self.sock, self.gen
            if sock is None:
                self._connect()
                continue
            job = self.co.take(timeout=0.5)
            if job is None:
                continue
            try:
                st = os.lstat(job["path"])
            except FileNotFoundError:
                self.stats["vanished"] += 1          # deleted before we got to it: nothing to scan
                continue
            except OSError:
                continue
            out = {"path": job["path"], "reason": "modified" if job["reason"] == "chmod-x"
                   else job["reason"], "size": st.st_size, "mtime": st.st_mtime,
                   "observed_at": round(job["observed_at"], 6)}
            line = (json.dumps(out, separators=(",", ":")) + "\n").encode()
            with self.lock:
                if self.sock is not sock:            # reconnected meanwhile: retry later
                    self.co.add(job["path"], job["reason"], job["observed_at"])
                    continue
                self.inflight.setdefault(job["path"], []).append(job)
            try:
                sock.sendall(line)
                self.stats["sent"] += 1
                if VERBOSE:
                    log(f"submit {out['reason']}: {out['path']}")
            except OSError as e:
                self._drop(gen, f"send failed: {e.strerror}")


# --------------------------------------------------------------------------- #
#  Watcher
# --------------------------------------------------------------------------- #
class Watcher:
    def __init__(self, root: str, co: Coalescer, stats: dict):
        self.root = os.path.abspath(root)
        self.co = co
        self.stats = stats
        self.ino = Inotify()
        self.ready = threading.Event()
        self.last_ok = time.time()
        self.wd_path: dict[int, str] = {}
        self.executable: set[str] = set()      # files known to have an x bit (to detect +x)
        self.new_files: set[str] = set()       # IN_CREATE seen, waiting for IN_CLOSE_WRITE

    # -- tree walking -- #
    def _watch_tree(self, top: str, submit_existing: bool, since: float = 0.0) -> None:
        """Add watches for top and every subdir. Optionally submit relevant files found
        (used for directories that appear after startup and for overflow recovery)."""
        stack = [top]
        while stack:
            d = stack.pop()
            try:
                wd = self.ino.add_watch(d)
                self.wd_path[wd] = d
            except OSError as e:
                if e.errno == errno.ENOSPC:
                    log(f"WARNING inotify watch limit reached at {d}; raise "
                        f"fs.inotify.max_user_watches")
                continue
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for ent in it:
                    try:
                        if ent.is_dir(follow_symlinks=False):
                            stack.append(ent.path)
                        elif ent.is_file(follow_symlinks=False):
                            st = ent.stat(follow_symlinks=False)
                            if st.st_mode & 0o111:
                                if submit_existing and ent.path not in self.executable \
                                        and st.st_ctime >= since:
                                    self.co.add(ent.path, "chmod-x", time.time())
                                self.executable.add(ent.path)
                            if submit_existing and is_relevant_name(ent.name) \
                                    and st.st_ctime >= since:
                                self.co.add(ent.path, "created" if since == 0.0 else "modified",
                                            time.time())
                    except OSError:
                        pass

    def initial_scan(self) -> None:
        while not os.path.isdir(self.root):
            log(f"waiting for {self.root} to exist")
            time.sleep(1)
        t0 = time.time()
        self._watch_tree(self.root, submit_existing=False)
        log(f"watching {len(self.wd_path):,} directories under {self.root} "
            f"({time.time() - t0:.1f}s)")

    def _rescan(self, since: float) -> None:
        log(f"inotify queue OVERFLOW: rescanning for changes since {since:.3f}")
        self.stats["overflows"] += 1
        self._watch_tree(self.root, submit_existing=True, since=since)

    # -- event handling -- #
    def _check_exec(self, path: str, now: float) -> None:
        try:
            st = os.lstat(path)
        except OSError:
            self.executable.discard(path)
            return
        if not stat.S_ISREG(st.st_mode):
            return
        if st.st_mode & 0o111:
            if path not in self.executable:
                self.executable.add(path)
                self.co.add(path, "chmod-x", now)
        else:
            self.executable.discard(path)
        # any other IN_ATTRIB (atime/mtime touch, chown, same mode) is metadata-only noise

    def dispatch(self, path: str, name: str, ev: str, is_dir: bool, now: float) -> None:
        """Backend-neutral event handling. ev in create|close_write|moved_to|attrib|gone."""
        if is_dir:
            if ev in ("create", "moved_to"):
                self.on_new_dir(path)
            return
        if ev == "create":
            self.new_files.add(path)
        elif ev == "close_write":
            created = path in self.new_files
            self.new_files.discard(path)
            if is_relevant_name(name):
                self.co.add(path, "created" if created else "modified", now)
            if created:
                self._check_exec(path, now)
        elif ev == "moved_to":
            self.new_files.discard(path)
            if is_relevant_name(name):
                self.co.add(path, "replaced", now)
            self._check_exec(path, now)
        elif ev == "attrib":
            self._check_exec(path, now)
        elif ev == "gone":
            self.new_files.discard(path)
            self.executable.discard(path)

    def on_new_dir(self, path: str) -> None:
        # new dir: watch it, then sweep it (files may land before the watch exists)
        self._watch_tree(path, submit_existing=True)

    def handle(self, wd: int, mask: int, name: str, now: float) -> None:
        if mask & IN_IGNORED:
            self.wd_path.pop(wd, None)
            return
        base = self.wd_path.get(wd)
        if base is None or not name:            # unknown wd / event on the dir itself
            return
        if mask & IN_CREATE:
            ev = "create"
        elif mask & IN_CLOSE_WRITE:
            ev = "close_write"
        elif mask & IN_MOVED_TO:
            ev = "moved_to"
        elif mask & IN_ATTRIB:
            ev = "attrib"
        elif mask & (IN_DELETE | IN_MOVED_FROM):
            ev = "gone"
        else:
            return
        self.dispatch(os.path.join(base, name), name, ev, bool(mask & IN_ISDIR), now)

    def run(self, stop: threading.Event) -> None:
        self.initial_scan()
        self.last_ok = time.time()
        self.ready.set()
        while not stop.is_set():
            events = self.ino.read_events(0.5)
            now = time.time()
            overflow = False
            for wd, mask, _cookie, name in events:
                self.stats["events"] += 1
                if mask & IN_Q_OVERFLOW:
                    overflow = True
                    continue
                try:
                    self.handle(wd, mask, name, now)
                except Exception as e:          # never let one odd event kill the watcher
                    log(f"error handling event on {name!r}: {e!r}")
            if overflow:
                # events were lost somewhere after last_ok: catch up by ctime (2s slack)
                self._rescan(since=self.last_ok - 2.0)
            self.last_ok = now                  # everything read so far is handled


# --------------------------------------------------------------------------- #
#  fanotify backend (preferred: one filesystem-wide mark, no per-directory watches)
# --------------------------------------------------------------------------- #
FAN_CLOEXEC, FAN_NONBLOCK, FAN_UNLIMITED_QUEUE, FAN_UNLIMITED_MARKS = 0x1, 0x2, 0x10, 0x20
FAN_REPORT_DIR_FID, FAN_REPORT_NAME = 0x400, 0x800
FAN_MARK_ADD, FAN_MARK_FILESYSTEM = 0x1, 0x100
FAN_ATTRIB, FAN_CLOSE_WRITE, FAN_MOVED_FROM, FAN_MOVED_TO = 0x4, 0x8, 0x40, 0x80
FAN_CREATE, FAN_DELETE, FAN_Q_OVERFLOW, FAN_ONDIR = 0x100, 0x200, 0x4000, 0x40000000
FAN_EVENT_INFO_TYPE_DFID_NAME = 2
AT_FDCWD = -100
FAN_MASK = (FAN_CLOSE_WRITE | FAN_MOVED_TO | FAN_MOVED_FROM | FAN_CREATE | FAN_DELETE |
            FAN_ATTRIB | FAN_ONDIR)
_META = struct.Struct("=IBBHQii")         # struct fanotify_event_metadata (24 bytes)
_INFO_HDR = struct.Struct("=BBH")         # struct fanotify_event_info_header
_FH_HDR = struct.Struct("=Ii")            # struct file_handle: handle_bytes, handle_type


class Fanotify:
    def __init__(self, root: str):
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64,
                                       ctypes.c_int, ctypes.c_char_p]
        libc.open_by_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        self._obh = libc.open_by_handle_at
        flags = (FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS |
                 FAN_REPORT_DIR_FID | FAN_REPORT_NAME)
        self.fd = libc.fanotify_init(flags, os.O_RDONLY | getattr(os, "O_LARGEFILE", 0))
        if self.fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, f"fanotify_init: {os.strerror(e)}")
        if libc.fanotify_mark(self.fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_MASK,
                              AT_FDCWD, os.fsencode(root)) < 0:
            e = ctypes.get_errno()
            os.close(self.fd)
            raise OSError(e, f"fanotify_mark: {os.strerror(e)}")
        self.mount_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        self._dir_cache: dict[bytes, tuple[str, float]] = {}

    def resolve_dir(self, handle: bytes) -> str | None:
        """Directory file handle -> current path (short TTL cache; dirs can be renamed)."""
        now = time.monotonic()
        hit = self._dir_cache.get(handle)
        if hit and now - hit[1] < 1.0:
            return hit[0]
        fd = self._obh(self.mount_fd, handle, os.O_RDONLY | os.O_DIRECTORY | 0o10000000)  # O_PATH
        if fd < 0:
            return None                        # dir already gone (ESTALE)
        try:
            path = os.readlink(f"/proc/self/fd/{fd}")
        finally:
            os.close(fd)
        if len(self._dir_cache) > 100_000:
            self._dir_cache.clear()
        self._dir_cache[handle] = (path, now)
        return path

    def read_events(self, timeout: float):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return []
        try:
            buf = os.read(self.fd, 1 << 20)
        except BlockingIOError:
            return []
        out, i = [], 0
        while i + _META.size <= len(buf):
            ev_len, _v, _r, meta_len, mask, fd, _pid = _META.unpack_from(buf, i)
            if ev_len < _META.size:
                break
            if fd >= 0:
                os.close(fd)
            if mask & FAN_ONDIR and mask & (FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE):
                self._dir_cache.clear()          # a directory moved: cached paths may be stale
            j, end = i + meta_len, i + ev_len
            dpath = name = None
            while j + _INFO_HDR.size <= end:
                itype, _pad, ilen = _INFO_HDR.unpack_from(buf, j)
                if ilen == 0:
                    break
                if itype == FAN_EVENT_INFO_TYPE_DFID_NAME:
                    k = j + _INFO_HDR.size + 8                   # skip fsid
                    hbytes, _htype = _FH_HDR.unpack_from(buf, k)
                    handle = bytes(buf[k:k + _FH_HDR.size + hbytes])
                    raw = buf[k + _FH_HDR.size + hbytes:j + ilen]
                    name = os.fsdecode(raw.split(b"\0", 1)[0])
                    dpath = self.resolve_dir(handle)
                j += ilen
            out.append((mask, dpath, name))
            i += ev_len
        return out


_FAN_ORDER = ((FAN_CREATE, "create"), (FAN_MOVED_TO, "moved_to"), (FAN_CLOSE_WRITE, "close_write"),
              (FAN_ATTRIB, "attrib"), (FAN_DELETE | FAN_MOVED_FROM, "gone"))


class FanotifyWatcher(Watcher):
    """Same filtering/dispatch as the inotify watcher; events come from ONE filesystem mark.

    No tree walk is needed to start detecting. A background walk only learns which files are
    already executable (so +x can be told apart from a metadata touch); until it finishes, an
    IN_ATTRIB on an executable file we haven't seen yet is submitted (recall over precision).
    """

    def __init__(self, root: str, co: Coalescer, stats: dict):
        self.root = os.path.abspath(root)
        self.co, self.stats = co, stats
        self.executable: set[str] = set()
        self.new_files: set[str] = set()
        while not os.path.isdir(self.root):
            log(f"waiting for {self.root} to exist")
            time.sleep(1)
        self.fan = Fanotify(self.root)
        self.prefix = self.root.rstrip("/") + "/"
        self.exec_known = threading.Event()
        self.ready = threading.Event()
        self.last_ok = time.time()

    def on_new_dir(self, path: str) -> None:
        pass                                    # filesystem mark already covers new dirs

    def _learn_exec(self) -> None:
        t0, n = time.time(), 0
        for dp, _dirs, files in os.walk(self.root):
            for f in files:
                p = os.path.join(dp, f)
                try:
                    if os.lstat(p).st_mode & 0o111:
                        self.executable.add(p)
                except OSError:
                    pass
                n += 1
        self.exec_known.set()
        log(f"background walk: {n:,} files, {len(self.executable):,} already executable "
            f"({time.time() - t0:.1f}s)")

    def _check_exec(self, path: str, now: float) -> None:
        if not self.exec_known.is_set():
            try:
                st = os.lstat(path)
                if stat.S_ISREG(st.st_mode) and st.st_mode & 0o111 and path not in self.executable:
                    self.executable.add(path)
                    self.co.add(path, "chmod-x", now)
                    return
            except OSError:
                return
        super()._check_exec(path, now)

    def _rescan(self, since: float) -> None:
        log(f"fanotify queue OVERFLOW: rescanning for changes since {since:.3f}")
        self.stats["overflows"] += 1
        scan_for_changes(self.co, self.root, since)

    def run(self, stop: threading.Event) -> None:
        log(f"fanotify: filesystem mark on {self.root} (no per-directory watches)")
        threading.Thread(target=self._learn_exec, daemon=True, name="exec-walk").start()
        self.last_ok = time.time()
        self.ready.set()
        while not stop.is_set():
            events = self.fan.read_events(0.5)
            now = time.time()
            overflow = False
            for mask, dpath, name in events:
                self.stats["events"] += 1
                if mask & FAN_Q_OVERFLOW:
                    overflow = True
                    continue
                if not dpath or not name:
                    continue
                path = os.path.join(dpath, name)
                if not path.startswith(self.prefix):
                    continue                    # same filesystem, outside the watched tree
                # fanotify MERGES queued events on the same object (e.g. CREATE|CLOSE_WRITE
                # arrive as one record), so replay every bit in causal order.
                is_dir = bool(mask & FAN_ONDIR)
                for bit, ev in _FAN_ORDER:
                    if mask & bit:
                        try:
                            self.dispatch(path, name, ev, is_dir, now)
                        except Exception as e:
                            log(f"error handling event on {path!r}: {e!r}")
            if overflow:
                self._rescan(since=self.last_ok - 2.0)
            self.last_ok = now                  # everything read so far is handled


def make_watcher(co: Coalescer, stats: dict):
    backend = os.environ.get("DETECTOR_BACKEND", "auto")
    if backend in ("auto", "fanotify"):
        try:
            return FanotifyWatcher(SEED_TREE, co, stats)
        except (OSError, AttributeError) as e:
            if backend == "fanotify":
                raise
            log(f"fanotify unavailable ({e}); falling back to inotify")
    raise_inotify_limits()
    return Watcher(SEED_TREE, co, stats)


# --------------------------------------------------------------------------- #
#  Spool: crash-safe snapshot of everything not yet verdicted + a checkpoint
# --------------------------------------------------------------------------- #
class Spool:
    """Atomic JSON snapshot (write tmp + fsync + rename) every SNAPSHOT_INTERVAL.

    Holds: unsent jobs, jobs sent but not verdicted, dirty dirs, and a checkpoint time
    (every change observed before it is in the snapshot). On restart: reload all of that and
    catch up on the downtime with a ctime scan from the checkpoint."""

    def __init__(self, state_dir: str):
        self.dir = None
        for d in (state_dir, "/tmp/detector-state"):
            try:
                os.makedirs(d, exist_ok=True)
                if os.access(d, os.W_OK):
                    self.dir = d
                    break
            except OSError:
                continue
        self.path = os.path.join(self.dir, "spool.json") if self.dir else None
        if not self.path:
            log("WARNING: no writable state dir; queue will not survive a restart")

    def load(self) -> dict | None:
        if not self.path or not os.path.exists(self.path):
            return None
        try:
            with open(self.path) as fh:
                return json.load(fh)
        except (OSError, ValueError) as e:
            log(f"WARNING: unreadable spool {self.path}: {e}; falling back to full catch-up")
            return {"checkpoint": 0.0, "jobs": [], "dirty_dirs": {}}

    def save(self, checkpoint: float, jobs: list, dirty: dict) -> None:
        if not self.path:
            return
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w") as fh:
                json.dump({"version": 1, "checkpoint": checkpoint, "jobs": jobs,
                           "dirty_dirs": dirty}, fh, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except OSError as e:
            log(f"WARNING: spool write failed: {e}")


# --------------------------------------------------------------------------- #
def main() -> int:
    stats = dict(events=0, sent=0, accepted=0, busy=0, rejected=0, verdicts=0, malicious=0,
                 resubmitted=0, vanished=0, overflows=0, verdict_timeouts=0, restored=0,
                 caught_up=0)
    root = os.path.abspath(SEED_TREE).rstrip("/") + "/"

    def account_of(path: str) -> str:            # first path component under the tree root
        return path[len(root):].split("/", 1)[0] if path.startswith(root) else ""

    co = Coalescer(DEDUP_WINDOW, account_of)
    sender = Sender(SCANNER_SOCKET, co, stats)
    watcher = make_watcher(co, stats)
    stop = threading.Event()

    def on_signal(signum, _frame):
        log(f"signal {signum}: stopping")
        stop.set()
        sender.stop = True
        with co.cv:
            co.closed = True
            co.cv.notify_all()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    spool = Spool(STATE_DIR)
    state = spool.load()

    threading.Thread(target=sender.run, daemon=True, name="sender").start()
    wt = threading.Thread(target=watcher.run, args=(stop,), daemon=True, name="watcher")
    wt.start()

    if state is not None:
        # 1) restore what was queued / unverdicted at the last snapshot
        for j in state.get("jobs", []):
            co.add(j["path"], j["reason"], j["observed_at"])
        with co.cv:
            for d, t in state.get("dirty_dirs", {}).items():
                co.dirty_dirs[d] = min(co.dirty_dirs.get(d, t), t)
        stats["restored"] = len(state.get("jobs", []))
        since = float(state.get("checkpoint", 0.0)) - 2.0

        # 2) catch up on the downtime -- only AFTER the watcher is live, so no gap
        def catch_up():
            watcher.ready.wait()
            t0 = time.time()
            n = scan_for_changes(co, watcher.root, since)
            stats["caught_up"] = n
            log(f"restart catch-up: {n} file(s) changed since checkpoint "
                f"({time.time() - t0:.1f}s); restored {stats['restored']} queued job(s)")
        threading.Thread(target=catch_up, daemon=True, name="catch-up").start()

    last_save = {"sig": None, "t": 0.0}

    def snapshot(force: bool = False):
        """Write the spool only when the queue changed, or every 10 s to advance the
        checkpoint: an idle host costs one small write per 10 s, not one per second."""
        checkpoint = watcher.last_ok if watcher.ready.is_set() else time.time()
        sig = (co._seq, co.depth(), len(co.dirty_dirs), stats["accepted"], stats["verdicts"])
        if not force and sig == last_save["sig"] and time.time() - last_save["t"] < 10.0:
            return
        jobs, dirty = co.snapshot()
        spool.save(checkpoint, jobs + sender.snapshot(), dirty)
        last_save["sig"], last_save["t"] = sig, time.time()

    prev = dict(stats)
    last_log = time.time()
    while not stop.wait(SNAPSHOT_INTERVAL):
        snapshot()
        for d, t in co.take_dirty(200):                   # drain overflow-mode dirty dirs
            scan_for_changes(co, d, t - 2.0, recursive=False)
        if time.time() - last_log < LOG_INTERVAL:
            continue
        last_log = time.time()
        co.prune()
        d = {k: stats[k] - prev[k] for k in stats}
        prev = dict(stats)
        log("events={events} sent={sent} accepted={accepted} busy={busy} verdicts={verdicts} "
            "resubmitted={resubmitted} vanished={vanished} overflows={overflows}".format(**d)
            + f" | pending={co.depth()} inflight={sum(map(len, sender.inflight.values()))} "
              f"awaiting_verdict={len(sender.outstanding)} window={sender.cwnd:.0f}"
              f" dirty_dirs={len(co.dirty_dirs)}")
    snapshot(force=True)                                  # graceful stop: persist everything
    log("stopped (state saved)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
