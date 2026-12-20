#!/bin/sh
# Entrypoint: reads SEED_TREE + SCANNER_SOCKET from the environment, runs until signalled.
# Needs only python3 (stdlib) on Linux; no extra packages.
exec python3 -u "$(dirname "$0")/detector.py"
