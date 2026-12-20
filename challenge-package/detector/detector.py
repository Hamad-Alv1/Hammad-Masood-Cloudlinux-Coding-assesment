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
DEDUP_WINDOW = float(os.environ.get("DETECTOR_DEDUP_WINDOW", "2.0"))
MAX_INFLIGHT = int(os.environ.get("DETECTOR_MAX_INFLIGHT", "128"))   # sent, not yet acked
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


# --------------------------------------------------------------------------- #
#  Coalescer: dedup + trailing-edge debounce + priority
# --------------------------------------------------------------------------- #
class Coalescer:
    """Holds at most ONE pending job per path.

    - A path already pending absorbs new changes (dedup) and keeps its earliest observed_at.
    - A path submitted < DEDUP_WINDOW ago is scheduled for last_sent + window (trailing edge),
      so bursts of rewrites become ~1 job/window/path but the final content is still scanned.
    - Ready jobs leave in priority order (new PHP / +x first), then oldest-first.
    """

    def __init__(self, window: float):
        self.window = window
        self.cv = threading.Condition()
        self.pending: dict[str, dict] = {}      # path -> job
        self.timers: list = []                  # (due, seq, path) not yet ready
        self.ready: list = []                   # (prio, observed_at, seq, path)
        self.last_sent: dict[str, float] = {}
        self._seq = 0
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
            now = time.time()
            due = max(now + delay, self.last_sent.get(path, 0.0) + self.window)
            self._seq += 1
            self.pending[path] = {"path": path, "reason": reason, "observed_at": observed_at,
                                  "prio": prio, "seq": self._seq}
            if due <= now:
                heapq.heappush(self.ready, (prio, observed_at, self._seq, path))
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
                        heapq.heappush(self.ready, (job["prio"], job["observed_at"], seq, path))
                while self.ready:
                    prio, _, seq, path = heapq.heappop(self.ready)
                    job = self.pending.get(path)
                    if job and job["seq"] == seq:
                        # the job may have been upgraded after it became ready
                        if job["prio"] < prio:
                            heapq.heappush(self.ready, (job["prio"], job["observed_at"], seq, path))
                            continue
                        del self.pending[path]
                        self.last_sent[path] = now
                        return job
                if self.closed or now >= deadline:
                    return None
                wait = deadline - now
                if self.timers:
                    wait = min(wait, max(0.001, self.timers[0][0] - now))
                self.cv.wait(wait)

    def depth(self) -> int:
        with self.cv:
            return len(self.pending)

    def prune(self) -> None:
        cutoff = time.time() - self.window
        with self.cv:
            self.last_sent = {p: t for p, t in self.last_sent.items() if t > cutoff}


# --------------------------------------------------------------------------- #
#  Sender: socket client with backpressure + at-least-once delivery
# --------------------------------------------------------------------------- #
class Sender:
    """Keeps one connection to the scanner.

    - inflight:    sent, awaiting ack           (bounded by MAX_INFLIGHT)
    - outstanding: accepted, awaiting a verdict (if the scanner drops while these are queued
                   on its side, they are resubmitted -> at-least-once, nothing silently lost)
    - "busy" ack:  job goes back to the coalescer with exponential backoff.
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
            with self.lock:
                self.outstanding.pop(path, None)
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
                self.outstanding[path] = job
                self.backoff = 0.0
        elif msg.get("reason") == "busy":
            self.stats["busy"] += 1
            with self.lock:
                self.backoff = min(max(self.backoff * 2, 0.05), 1.0)
                self.pause_until = time.time() + self.backoff
            self.co.add(job["path"], job["reason"], job["observed_at"], delay=self.backoff)
        else:
            self.stats["rejected"] += 1
            log(f"scanner rejected job: {msg}")

    # -- outbound loop -- #
    def run(self) -> None:
        self._connect()
        while not self.stop:
            with self.lock:
                while not self.stop and (sum(map(len, self.inflight.values())) >= MAX_INFLIGHT
                                         or time.time() < self.pause_until):
                    self.lock.wait(max(0.005, self.pause_until - time.time()))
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

    def handle(self, wd: int, mask: int, name: str, now: float) -> None:
        if mask & IN_IGNORED:
            self.wd_path.pop(wd, None)
            return
        base = self.wd_path.get(wd)
        if base is None:
            return
        if not name:                            # event on the watched dir itself
            return
        path = os.path.join(base, name)
        if mask & IN_ISDIR:
            if mask & (IN_CREATE | IN_MOVED_TO):
                # new dir: watch it, then sweep it (files may land before the watch exists)
                self._watch_tree(path, submit_existing=True)
            return
        if mask & IN_CREATE:
            self.new_files.add(path)
            return
        if mask & IN_CLOSE_WRITE:
            created = path in self.new_files
            self.new_files.discard(path)
            if is_relevant_name(name):
                self.co.add(path, "created" if created else "modified", now)
            self._check_exec(path, now) if created else None
            return
        if mask & IN_MOVED_TO:
            self.new_files.discard(path)
            if is_relevant_name(name):
                self.co.add(path, "replaced", now)
            self._check_exec(path, now)
            return
        if mask & IN_ATTRIB:
            self._check_exec(path, now)
            return
        if mask & (IN_DELETE | IN_MOVED_FROM):
            self.new_files.discard(path)
            self.executable.discard(path)

    def run(self, stop: threading.Event) -> None:
        self.initial_scan()
        last_ok = time.time()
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
                self._rescan(since=last_ok - 2.0)
            if events:
                last_ok = now


# --------------------------------------------------------------------------- #
def main() -> int:
    stats = dict(events=0, sent=0, accepted=0, busy=0, rejected=0, verdicts=0, malicious=0,
                 resubmitted=0, vanished=0, overflows=0)
    raise_inotify_limits()
    co = Coalescer(DEDUP_WINDOW)
    sender = Sender(SCANNER_SOCKET, co, stats)
    watcher = Watcher(SEED_TREE, co, stats)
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

    threading.Thread(target=sender.run, daemon=True, name="sender").start()
    wt = threading.Thread(target=watcher.run, args=(stop,), daemon=True, name="watcher")
    wt.start()

    prev = dict(stats)
    while not stop.wait(LOG_INTERVAL):
        co.prune()
        d = {k: stats[k] - prev[k] for k in stats}
        prev = dict(stats)
        log("events={events} sent={sent} accepted={accepted} busy={busy} verdicts={verdicts} "
            "resubmitted={resubmitted} vanished={vanished} overflows={overflows}".format(**d)
            + f" | pending={co.depth()} inflight={sum(map(len, sender.inflight.values()))} "
              f"awaiting_verdict={len(sender.outstanding)}")
    log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
