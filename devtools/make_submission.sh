#!/usr/bin/env bash
# Build submission.patch (+ submission.tar.gz) against a FRESH copy of the original package,
# inside Linux (so run.sh keeps its +x bit), then verify it applies cleanly to another fresh copy
# and that run.sh starts. Output: ./submission/
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
ROOT="$(pwd -W 2>/dev/null || pwd)"
mkdir -p submission
docker run --rm -v "$ROOT":/repo:ro -v "$ROOT/submission":/out --entrypoint bash challenge-fixtures -c '
set -euo pipefail
git config --global user.email candidate@example.com; git config --global user.name candidate
mkdir -p /b && tar -xzf /repo/challenge-package.tar.gz -C /b && cd /b/challenge-package
cp /repo/challenge-package/detector/run.sh /repo/challenge-package/detector/detector.py \
   /repo/challenge-package/detector/RATIONALE.md detector/
chmod 644 detector/detector.py detector/RATIONALE.md; chmod 755 detector/run.sh
cp detector/RATIONALE.md RATIONALE.md
python3 packaging/make_submission.py --archive
cp submission.patch submission.tar.gz RATIONALE.md /out/
echo "--- verify: apply to a fresh copy"
mkdir -p /v && tar -xzf /repo/challenge-package.tar.gz -C /v && cd /v/challenge-package
git apply --check /out/submission.patch && git apply /out/submission.patch
ls -l detector/
test -x detector/run.sh && echo "run.sh is executable"
python3 -c "import ast;ast.parse(open(\"detector/detector.py\").read())" && echo "detector.py parses"
tar -tzf /out/submission.tar.gz
'
ls -l submission/
