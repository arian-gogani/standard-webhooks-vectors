#!/bin/sh
# Runs the Go runner test (stderr) and emits the protocol lines (stdout).
set -e
cd "$(dirname "$0")"
go test -run TestRunner -count=1 1>&2
cat runner_out.jsonl
