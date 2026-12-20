#!/usr/bin/env bash
# Phase 3 measurements (dev tooling): detector CPU per event, memory per pending path,
# spool cost, walk speed. Runs fully inside one privileged container on an ext4 volume.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
ROOT="$(pwd -W 2>/dev/null || pwd)"
docker volume create chbench >/dev/null
docker run --rm --privileged -v chbench:/b -v "$ROOT/challenge-package/detector":/detector:ro \
  --entrypoint bash challenge-fixtures -c '
set -e
rm -rf /b/*; mkdir -p /b/home /b/state
N=${N:-60000}
cpu(){ awk "{print (\$14+\$15)/100}" /proc/$1/stat; }
rss(){ awk "/VmRSS/{print \$2}" /proc/$1/status; }
challenge scanner --socket /b/s.sock --rate 1000000 --queue-size 1000000 2>/dev/null & SCAN=$!
sleep 1
SEED_TREE=/b/home SCANNER_SOCKET=/b/s.sock DETECTOR_STATE_DIR=/b/state DETECTOR_LOG_INTERVAL=1 \
  DETECTOR_WINDOW_MAX=5000 DETECTOR_WINDOW_INIT=2000 python3 -u /detector/detector.py 2>/b/det.log & DET=$!
sleep 2
echo "baseline: cpu=$(cpu $DET)s rss=$(rss $DET)KB"
mk(){ python3 - "$1" "$2" "$3" <<PY
import os, sys, time
ext, n, acct = sys.argv[1], int(sys.argv[2]), sys.argv[3]
t = time.time()
for i in range(n):
    d = f"/b/home/{acct}{i % 50}/public_html/d{i % 1000}"
    os.makedirs(d, exist_ok=True)
    with open(f"{d}/f{i}{ext}", "wb") as fh: fh.write(b"<?php ?>")
print(f"  wrote {n} {ext} files in {time.time()-t:.1f}s ({n/(time.time()-t):.0f}/s)")
PY
}
waitidle(){ for i in $(seq 1 120); do sleep 1; l=$(tail -1 /b/det.log); case "$l" in *"events=0 "*"pending=0 "*) return;; esac; done; }
c0=$(cpu $DET); mk .php $N a; waitidle; c1=$(cpu $DET)
sum(){ grep -o " $1=[0-9]*" /b/det.log | cut -d= -f2 | awk "{s+=\$1} END{print s}"; }
ev=$(sum events); sent=$(sum sent)
echo "RELEVANT: events=$ev sent=$sent detector_cpu=$(awk "BEGIN{print $c1-$c0}")s"
c0=$(cpu $DET); e0=$ev; mk .log $N n; waitidle; c1=$(cpu $DET)
ev=$(sum events)
echo "NOISE: events=$((ev-e0)) detector_cpu=$(awk "BEGIN{print $c1-$c0}")s"
# memory per pending path: scanner down, queue builds up
kill $SCAN; sleep 1; r0=$(rss $DET)
mk .php $N p; sleep 4
pend=$(tail -1 /b/det.log | grep -o "pending=[0-9]*" | cut -d= -f2)
r1=$(rss $DET); echo "PENDING: pending=$pend rss_delta=$((r1-r0))KB spool=$(stat -c %s /b/state/spool.json)B"
python3 - <<PY
import json, time, os
d = json.load(open("/b/state/spool.json")); t = time.time()
for _ in range(5):
    with open("/b/state/x.json", "w") as fh: json.dump(d, fh, separators=(",", ":")); fh.flush(); os.fsync(fh.fileno())
print(f"SPOOL: {len(d[\"jobs\"])} jobs, one full snapshot write = {(time.time()-t)/5*1000:.0f} ms")
n = 0; t = time.time()
for dp, ds, fs in os.walk("/b/home"):
    for f in fs: os.lstat(os.path.join(dp, f)); n += 1
print(f"WALK: {n} files lstat-walked in {time.time()-t:.2f}s ({n/(time.time()-t):.0f} files/s, warm cache)")
PY
echo "final rss=$(rss $DET)KB"; nproc; grep MemTotal /proc/meminfo
kill $DET 2>/dev/null || true'
docker volume rm chbench >/dev/null
