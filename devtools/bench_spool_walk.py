import json, time, os
jobs = [{"path": f"/work/home/u{i % 2000}/public_html/wp-content/plugins/p/f{i}.php",
         "reason": "modified", "observed_at": 1.7e9 + i} for i in range(200000)]
for n in (60000, 200000):
    d = {"version": 1, "checkpoint": 1.7e9, "jobs": jobs[:n], "dirty_dirs": {}}
    t = time.time()
    for _ in range(3):
        with open("/tmp/x.json", "w") as fh:
            json.dump(d, fh, separators=(",", ":")); fh.flush(); os.fsync(fh.fileno())
    size = os.path.getsize("/tmp/x.json") / 1e6
    print(f"SPOOL: {n} jobs -> {size:.1f} MB, full write {(time.time() - t) / 3 * 1000:.0f} ms")
for label in ("first", "warm"):
    n = 0; t = time.time()
    for dp, ds, fs in os.walk("/work/home"):
        for f in fs:
            os.lstat(os.path.join(dp, f)); n += 1
    dt = time.time() - t
    print(f"WALK ({label}): {n} files in {dt:.2f}s = {n / dt:,.0f} files/s")
