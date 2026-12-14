#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5109 -- two upatches whose uprobe target the next boot does not find as
# built. The file of one is gone, as /tmp is a tmpfs in the guest, and the
# file of the other, on the root disk, is another build. The restore leaves
# both out instead of failing init: the boot completes, neither is loaded
# or archived, and status names the file each was left out for under
# BinariesCovered, with the verdict degraded. The unload directive of one
# and a load of the other take their marks away.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
: "${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}"
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
GONE=shirudo-test-uprobe
OTHER=shirudo-test-uprobe-root
BUILD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-uprobe-target
GONE_TARGET=/tmp/shirudo-test-uprobe-target
OTHER_TARGET=/usr/local/lib/shirudo-test-other/uprobe-target
PINS=/run/shirudo/bpffs/upatches
ARCHIVE=/var/lib/shirudo/upatches
LEFT_OUT="is not restored and its archive is removed, its uprobe target"
work=$SHIRUDO_TEST_RESULTS/restore-leaves-out
mkdir -p "$work"
for f in "$GONE" "$OTHER"; do
	[ -s "$SHIRUDO_TEST_FIXTURES_DIR/$f.upatch" ] ||
		test_skip_all "missing $f fixture"
	[ -s "$SHIRUDO_TEST_FIXTURES_DIR/$f.unload.upatch" ] ||
		test_skip_all "missing $f unload fixture"
done

# replace_with: rename a copy of the file $1 over the root disk's target.
replace_with() {
	cp "$1" "$OTHER_TARGET.new" &&
	mv "$OTHER_TARGET.new" "$OTHER_TARGET"
}

# covered: the verdict, then the status and the detail of BinariesCovered,
# a line each.
covered() {
	"$SHIRUDO_BIN" status --json >"$work/status.json" &&
	python3 - "$work/status.json" <<'PY'
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
row = next(c for c in status["conditions"] if c["type"] == "BinariesCovered")
print(status["status"])
print(row["status"])
print(row["detail"])
PY
}

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	mkdir -p "${OTHER_TARGET%/*}"
	cp "$BUILD" "$GONE_TARGET"
	replace_with "$BUILD"
	test_expect_success 'two upatches probe a file each' '
		"$SHIRUDO_BIN" upatch load \
			"$SHIRUDO_TEST_FIXTURES_DIR/$GONE.upatch" &&
		"$SHIRUDO_BIN" upatch load \
			"$SHIRUDO_TEST_FIXTURES_DIR/$OTHER.upatch" &&
		[ -d "$PINS/$GONE" ] && [ -d "$PINS/$OTHER" ] &&
		[ -e "$ARCHIVE/$GONE.upatch" ] && [ -e "$ARCHIVE/$OTHER.upatch" ]
	'
	test_expect_success 'another build takes the place of the one on the root disk' '
		replace_with /bin/true
	'
	;;
2)
	restore() {
		"$SHIRUDO_BIN" upatch unload \
			"$SHIRUDO_TEST_FIXTURES_DIR/$OTHER.unload.upatch" >/dev/null 2>&1 || true
		rm -rf "${OTHER_TARGET%/*}" || true
	}
	trap restore EXIT
	trap 'exit 1' HUP INT TERM
	test_expect_success 'the boot completed without the two upatches' '
		"$SHIRUDO_BIN" status --json >"$work/status.json" &&
		python3 - "$work/status.json" <<'"'"'PY'"'"' &&
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
assert status["tpm"]["bound_in"] == "initrd", status["tpm"]
assert status["status"] == "degraded", status["status"]
assert status["reason"] == \
    "a file a upatch labels or probes runs without it", status["reason"]
PY
		[ ! -e "$PINS/$GONE" ] && [ ! -e "$PINS/$OTHER" ] &&
		[ ! -e "$ARCHIVE/$GONE.upatch" ] &&
		[ ! -e "$ARCHIVE/$OTHER.upatch" ]
	'
	test_expect_success 'the journal says which were left out and why' '
		journalctl -b -u shirudo-initrd.service --no-pager \
			>"$work/journal" 2>/dev/null &&
		grep -qF "boot-restore: $GONE $LEFT_OUT $GONE_TARGET is missing" \
			"$work/journal" &&
		grep -qF "boot-restore: $OTHER $LEFT_OUT $OTHER_TARGET is another build" \
			"$work/journal"
	'
	test_expect_success 'status counts both' '
		covered >"$work/got" &&
		[ "$(sed -n 2p "$work/got")" = WARN ] &&
		sed -n 3p "$work/got" |
			grep -q "^2 files run without their upatch: $GONE.* (not restored at boot: "
	'
	test_expect_success 'the unload directive of one takes its mark away' '
		"$SHIRUDO_BIN" upatch unload \
			"$SHIRUDO_TEST_FIXTURES_DIR/$GONE.unload.upatch" &&
		covered >"$work/got" &&
		printf "%s\n" degraded WARN \
			"1 files run without their upatch: $OTHER on $OTHER_TARGET (not restored at boot: another build)" \
			>"$work/want" &&
		diff -u "$work/want" "$work/got" >&2
	'
	test_expect_success 'a load of the other for its file does the same' '
		replace_with "$BUILD" &&
		"$SHIRUDO_BIN" upatch load \
			"$SHIRUDO_TEST_FIXTURES_DIR/$OTHER.upatch" &&
		[ -d "$PINS/$OTHER" ] &&
		covered >"$work/got" &&
		[ "$(sed -n 2p "$work/got")" = OK ]
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done
