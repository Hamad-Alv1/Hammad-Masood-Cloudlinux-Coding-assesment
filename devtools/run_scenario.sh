#!/usr/bin/env bash
# Local end-to-end run: seed (once) -> scanner -> detector -> load scenario -> score.
# Everything shares a Docker *named volume* (inotify + UNIX sockets don't work on Windows
# bind mounts). Dev tooling only; not part of the submission.
#
#   devtools/run_scenario.sh steady --duration 20
#   devtools/run_scenario.sh burst --burst-size 5000
#   SCANNER_ARGS="--flap-up-ms 3000 --flap-down-ms 1500" devtools/run_scenario.sh steady --duration 20
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
IMG=challenge-fixtures
VOL=chwork
DET="$(pwd -W 2>/dev/null || pwd)/challenge-package/detector"
SCEN="${1:-steady}"; shift || true

docker volume inspect $VOL >/dev/null 2>&1 || docker volume create $VOL >/dev/null
# fresh tree every run (the load driver's chmod +x etc. would otherwise carry over)
docker run --rm -v $VOL:/work --entrypoint sh $IMG -c 'rm -rf /work/home /work/seed.json'
if true; then
  docker run --rm -v $VOL:/work $IMG seed --root /work/home --accounts ${ACCOUNTS:-10} \
    --files-per-account ${FILES:-800} --seed 0 --manifest /work/seed.json
fi
docker rm -f ch-scanner ch-detector >/dev/null 2>&1 || true
docker run --rm -v $VOL:/work --entrypoint sh $IMG -c 'rm -f /work/jobs.ndjson /work/oracle.ndjson'

docker run -d --name ch-scanner -v $VOL:/work $IMG scanner \
  --socket /work/run/scanner/intake.sock --rate ${RATE:-200} --jobs-log /work/jobs.ndjson \
  ${SCANNER_ARGS:-} >/dev/null
sleep 1
docker run -d --name ch-detector --privileged -v $VOL:/work -v "$DET":/detector:ro \
  -e SEED_TREE=/work/home -e SCANNER_SOCKET=/work/run/scanner/intake.sock \
  ${DETECTOR_ENV:-} --entrypoint sh $IMG /detector/run.sh >/dev/null
sleep ${WARMUP:-3}

docker run --rm -v $VOL:/work $IMG load --manifest /work/seed.json --scenario "$SCEN" \
  --oracle /work/oracle.ndjson --seed ${LOADSEED:-$RANDOM} "$@"
sleep ${DRAIN:-6}

echo "---- detector log (tail)"; docker logs ch-detector 2>&1 | tail -${LOGTAIL:-8}
echo "---- scanner log (tail)";  docker logs ch-scanner 2>&1 | tail -3
docker run --rm -v $VOL:/work -v "$(pwd -W 2>/dev/null || pwd)/devtools":/dev-tools:ro \
  --entrypoint python3 $IMG /dev-tools/score.py /work/oracle.ndjson /work/jobs.ndjson
[ -n "${KEEP:-}" ] || docker rm -f ch-scanner ch-detector >/dev/null
