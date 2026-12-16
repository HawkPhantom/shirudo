#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5110 -- a boot restore that fails takes back what it restored. Of two
# upatches loaded, the next boot restores the first in name order and
# fails on the second, whose uprobe target a symbolic link loop stands
# in for: the restore leaves out a target that is missing or another
# build, never one that cannot be opened. init then takes the first back
# out, binds no register and keeps both archives, and the init of the
# root file system refuses the pending activation. The family's VM runs
# no other test, as no command but status runs after the second boot.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
: "${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}"
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
FIRST=shirudo-test-basic
FAILS=shirudo-test-uprobe-root
BUILD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-uprobe-target
TARGET=/usr/local/lib/shirudo-test-other/uprobe-target
PINS=/run/shirudo/bpffs/upatches
ARCHIVE=/var/lib/shirudo/upatches
work=$SHIRUDO_TEST_RESULTS/restore-takes-back
mkdir -p "$work"
for f in "$FIRST" "$FAILS"; do
	[ -s "$SHIRUDO_TEST_FIXTURES_DIR/$f.upatch" ] ||
		test_skip_all "missing $f fixture"
done

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	mkdir -p "${TARGET%/*}"
	cp "$BUILD" "$TARGET"
	test_expect_success 'two upatches are loaded and archived' '
		"$SHIRUDO_BIN" upatch load \
			"$SHIRUDO_TEST_FIXTURES_DIR/$FIRST.upatch" &&
		"$SHIRUDO_BIN" upatch load \
			"$SHIRUDO_TEST_FIXTURES_DIR/$FAILS.upatch" &&
		[ -d "$PINS/$FIRST" ] && [ -d "$PINS/$FAILS" ] &&
		[ -e "$ARCHIVE/$FIRST.upatch" ] && [ -e "$ARCHIVE/$FAILS.upatch" ]
	'
	test_expect_success 'a symbolic link loop takes the place of the uprobe target' '
		rm -f "$TARGET" &&
		ln -s "${TARGET##*/}" "$TARGET" &&
		! cat "$TARGET" >/dev/null 2>&1
	'
	;;
2)
	test_expect_success 'the restore stopped at the second upatch' '
		journalctl -b -u shirudo-initrd.service --no-pager \
			>"$work/journal" 2>/dev/null &&
		grep -qF "boot-restore: failed to apply $FAILS.upatch" \
			"$work/journal" &&
		grep -qF "init: boot-restore failed; further changes and attestation remain blocked" \
			"$work/journal"
	'
	test_expect_success 'and took the first back out, keeping both archives' '
		grep -qF "boot-restore: $FIRST is taken back out, as no register measures it" \
			"$work/journal" &&
		[ ! -e "$PINS/$FIRST" ] && [ ! -e "$PINS/$FAILS" ] &&
		[ -e "$ARCHIVE/$FIRST.upatch" ] && [ -e "$ARCHIVE/$FAILS.upatch" ]
	'
	test_expect_success 'enforcement is up, with no register and the activation pending' '
		{ "$SHIRUDO_BIN" status --json >"$work/status.json" || true; } &&
		python3 - "$work/status.json" <<'"'"'PY'"'"'
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
rows = {c["type"]: c for c in status["conditions"]}
assert status["status"] == "reboot-pending", status["status"]
assert rows["LsmAttached"]["status"] == "OK", rows["LsmAttached"]
assert rows["ChainIntact"]["detail"] == \
    "no register bound this boot (init incomplete)", rows["ChainIntact"]
PY
	'
	test_expect_success 'the init of the root file system refuses the pending activation' '
		! "$SHIRUDO_BIN" init >/dev/null 2>"$work/init.err" &&
		grep -qF "image: activation is pending; further changes are blocked" \
			"$work/init.err" &&
		[ ! -e "$PINS/$FIRST" ]
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done
