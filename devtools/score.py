#!/usr/bin/env python3
"""Local self-check: compare jobs the scanner received (--jobs-log) with the load generator's
ground-truth log (--oracle). Dev tooling only; not part of the submission.

usage: score.py oracle.ndjson jobs.ndjson
"""
import json
import sys
from collections import Counter, defaultdict


def load(p):
    with open(p) as fh:
        return [json.loads(l) for l in fh if l.strip()]


def pct(xs, q):
    if not xs:
        return float("nan")
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def main():
    oracle, jobs = load(sys.argv[1]), load(sys.argv[2])
    rel = [o for o in oracle if o["class"] == "relevant"]
    noise_paths = {o["path"] for o in oracle if o["class"] == "noise"}
    rel_paths = {o["path"] for o in rel}
    first_change = {}
    for o in rel:
        first_change.setdefault(o["path"], o["ts"])

    accepted = [j for j in jobs if j["accepted"]]
    acc_paths = Counter(j["path"] for j in accepted)
    sub_paths = Counter(j["path"] for j in jobs)

    hit = rel_paths & set(acc_paths)
    missed = sorted(rel_paths - set(acc_paths))
    false_pos = sorted(p for p in acc_paths if p not in rel_paths)
    fp_noise = [p for p in false_pos if p in noise_paths]

    # latency: first accepted job per path vs first oracle change on that path
    first_acc = {}
    for j in accepted:
        first_acc.setdefault(j["path"], j["recv_ts"])
    lat = [first_acc[p] - first_change[p] for p in hit]
    needles = [o for o in rel if o.get("is_needle")]

    print(f"oracle: {len(oracle)} ops, {len(rel)} relevant ops on {len(rel_paths)} paths, "
          f"{len(oracle) - len(rel)} noise ops")
    print(f"scanner: {len(jobs)} jobs received, {len(accepted)} accepted, "
          f"{len(jobs) - len(accepted)} busy/rejected")
    print(f"RECALL (paths)   : {len(hit)}/{len(rel_paths)} = {len(hit) / max(1, len(rel_paths)):.1%}")
    print(f"PRECISION (paths): {len(hit)}/{len(acc_paths)} = {len(hit) / max(1, len(acc_paths)):.1%}"
          f"  (false positives: {len(false_pos)}, of which oracle-noise: {len(fp_noise)})")
    print(f"DEDUP            : {len(accepted)} accepted jobs for {len(rel)} relevant ops "
          f"({len(accepted) / max(1, len(rel)):.2f} jobs/op)")
    print(f"LATENCY (s)      : p50={pct(lat, .5):.3f} p95={pct(lat, .95):.3f} max={pct(lat, 1):.3f}")
    for n in needles:
        t = first_acc.get(n["path"])
        print(f"NEEDLE           : {n['path']} -> "
              + (f"accepted after {t - n['ts']:.3f}s" if t else "MISSED"))
    for p in missed[:10]:
        print(f"  missed: {p}")
    for p in false_pos[:10]:
        print(f"  false+: {p}")


if __name__ == "__main__":
    main()
