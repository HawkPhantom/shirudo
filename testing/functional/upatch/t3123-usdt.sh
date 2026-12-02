#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3123 -- live usdt and sleepable usdt.s upatches read the args of a
# host-built target's probes, the kernel holds a probe's semaphore up while
# its upatch is loaded, and a changed target is refused before any BPF
# load.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-usdt
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
SLEEP_NAME=shirudo-test-usdt-sleepable
SLEEP_LOAD="$FIXTURES/$SLEEP_NAME.upatch"
SLEEP_UNLOAD="$FIXTURES/$SLEEP_NAME.unload.upatch"
TARGET="$FIXTURES/shirudo-test-usdt-target"
RUNTIME=/tmp/shirudo-test-usdt-target
PIN="/run/shirudo/bpffs/upatches/$NAME"
SLEEP_PIN="/run/shirudo/bpffs/upatches/$SLEEP_NAME"
WORK=$(mktemp -d)
cleanup() {
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	fi
	if [ -e "$SLEEP_PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$SLEEP_UNLOAD" >/dev/null 2>&1 || true
	fi
	rm -rf "$WORK" || true
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD" "$SLEEP_LOAD" "$SLEEP_UNLOAD" "$TARGET"; do
	[ -s "$fixture" ] || test_skip_all "missing usdt fixture: $fixture"
done

# seen <name> <value>...: the seen map of <name> holds these values, slot by slot.
seen() {
	name=$1
	shift
	"$SHIRUDO_BIN" upatch get "$name" --json >"$WORK/$name.json" &&
	python3 - "$WORK/$name.json" "$@" <<'PY'
import json
import sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
seen = next(m for m in doc["upatch"]["maps"] if m["name"] == "seen")
values = {int(e["key"]): int(str(e["value"]), 0) for e in seen["entries"]}
want = [int(v) for v in sys.argv[2:]]
assert [values.get(slot, 0) for slot in range(len(want))] == want, values
PY
}

cp "$TARGET" "$RUNTIME"
cp "$RUNTIME" "$WORK/target.original"
cp /bin/true "$RUNTIME"
test_expect_success 'a changed target build ID is rejected before BPF load' '
	cat=$("$SHIRUDO_BIN" upatch load "$LOAD" \
		--report=- 2>/dev/null | report_field category) &&
	[ "$cat" = binary_mismatch ] &&
	[ ! -e "$PIN" ]
'
cp "$WORK/target.original" "$RUNTIME"

test_expect_success 'the semaphore is zero before a usdt upatch loads' '
	[ "$("$RUNTIME" semaphore)" = 0 ]
'

test_expect_success 'a usdt upatch loads and holds the probe semaphore up' '
	"$SHIRUDO_BIN" upatch load "$LOAD" >"$WORK/load.log" 2>&1 &&
	[ -e "$PIN" ] &&
	[ "$("$RUNTIME" semaphore)" -gt 0 ]
'

# Three runs: test:hit gets 1..3, 100..102, 3 * (1..3) and 7; test:twice
# fires its constant 5 at two sites.
test_expect_success 'each site runs its program with the args of its spec' '
	"$RUNTIME" 3 &&
	seen "$NAME" 3 6 303 39 30
'

test_expect_success 'the semaphore drops back to zero once the upatch unloads' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 &&
	[ ! -e "$PIN" ] &&
	[ "$("$RUNTIME" semaphore)" = 0 ]
'

test_expect_success 'a sleepable usdt.s reads its args on every run and unloads' '
	"$SHIRUDO_BIN" upatch load "$SLEEP_LOAD" >/dev/null 2>&1 &&
	[ -e "$SLEEP_PIN" ] &&
	"$RUNTIME" 2 &&
	seen "$SLEEP_NAME" 2 201 &&
	"$SHIRUDO_BIN" upatch unload "$SLEEP_UNLOAD" >/dev/null 2>&1 &&
	[ ! -e "$SLEEP_PIN" ]
'

test_done
