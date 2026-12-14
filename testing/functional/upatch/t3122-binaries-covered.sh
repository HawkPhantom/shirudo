#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3122 -- status tells when a file a loaded upatch labels or probes runs
# without it. BinariesCovered warns for a file that lost its policy label,
# for a copy renamed over the probed file and for another build in its
# place, each named once with what happened to it; the verdict is degraded
# and the keepalive carries the condition. The location keeps naming the
# probe by its signed path. A load of the upatch again clears the
# condition.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
: "${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}"
NAME=root-targets
LOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.upatch
UNLOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.unload.upatch
BUILD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-uprobe-target
TARGET=/usr/local/lib/shirudo-test/uprobe-target
PROBE=/run/shirudo/runtime/usr/bin/shirudo-policy-probe
PIN=/run/shirudo/bpffs/upatches/$NAME/link
WORK=

restore() {
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	fi
	rm -rf "${TARGET%/*}" || true
	[ -z "$WORK" ] || rm -rf "$WORK"
}
trap restore EXIT
trap 'exit 1' HUP INT TERM

[ -s "$LOAD" ] || test_skip_all "missing root-targets fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing root-targets unload fixture"
WORK=$(mktemp -d)
mkdir -p "${TARGET%/*}"
cp "$BUILD" "$TARGET"

# covered: the verdict, its reason, then the status and the detail of
# BinariesCovered, a line each, and last the condition's pair in the
# keepalive body.
covered() {
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	"$SHIRUDO_BIN" status --keepalive >"$WORK/keepalive.json" &&
	python3 - "$WORK/status.json" "$WORK/keepalive.json" <<'PY'
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
body = json.load(open(sys.argv[2], encoding="utf-8"))
row = next(c for c in status["conditions"] if c["type"] == "BinariesCovered")
print(status["status"])
print(status["reason"])
print(row["status"])
print(row["detail"])
print(body["cond"] >> 14 & 3)
PY
}

# location: where status says the upatch attaches.
location() {
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	python3 - "$WORK/status.json" "$NAME" <<'PY'
import json
import sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))["upatches_loaded"]
print(next(row["location"] for row in rows if row["name"] == sys.argv[2]))
PY
}

# replace_with: rename a copy of the file $1 over the probed one.
replace_with() {
	cp "$1" "$TARGET.new" &&
	mv "$TARGET.new" "$TARGET"
}

# expect_warn: BinariesCovered names the one file, with $1 as the reason.
expect_warn() {
	covered >"$WORK/got" &&
	cat >"$WORK/want" <<EOF &&
degraded
a file a upatch labels or probes runs without it
WARN
1 files run without their upatch: $NAME on $TARGET ($1)
2
EOF
	diff -u "$WORK/want" "$WORK/got" >&2
}

test_expect_success 'a loaded upatch covers the file it labels and probes' '
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	covered >"$WORK/got" &&
	[ "$(sed -n 3p "$WORK/got")" = OK ] &&
	[ "$(sed -n 5p "$WORK/got")" = 1 ] &&
	! grep -q "labels or probes runs without it" "$WORK/got"
'

test_expect_success 'a file that lost its policy label is reported' '
	"$PROBE" remove-policy "$TARGET" &&
	expect_warn "no policy label"
'

test_expect_success 'a copy renamed over the file is reported once' '
	replace_with "$BUILD" &&
	expect_warn "replaced by a copy of the same build"
'

test_expect_success 'status still names the probe by its signed path' '
	location >"$WORK/location" &&
	grep -Eqx "uprobe/$TARGET\\+0x[0-9a-f]+" "$WORK/location"
'

test_expect_success 'another build in its place is told from a copy' '
	replace_with /bin/true &&
	expect_warn "replaced by another build"
'

test_expect_success 'a load of the upatch again covers the file' '
	replace_with "$BUILD" &&
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" &&
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	covered >"$WORK/got" &&
	[ "$(sed -n 3p "$WORK/got")" = OK ] &&
	[ "$(sed -n 5p "$WORK/got")" = 1 ]
'

test_expect_success 'a file removed from its path is not reported' '
	rm "$TARGET" &&
	covered >"$WORK/got" &&
	[ "$(sed -n 3p "$WORK/got")" = OK ]
'
test_done
