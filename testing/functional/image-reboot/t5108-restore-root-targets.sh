#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5108 -- a upatch with a uprobe and a policy label on a file of the root
# disk, restored by the next boot. The initrd has no file at that path, so
# the restore reads the root file system below it: init completes, and the
# probe and the label are in the file that is there at boot, one renamed
# over the loaded one included.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
: "${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}"
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
NAME=root-targets
LOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.upatch
UNLOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.unload.upatch
TARGET=/usr/local/lib/shirudo-test/uprobe-target
PIN=/run/shirudo/bpffs/upatches/$NAME/link
work=$SHIRUDO_TEST_RESULTS/restore-root-targets
mkdir -p "$work"
[ -s "$LOAD" ] || test_skip_all "missing root-targets fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing root-targets unload fixture"

# hits: the calls the probe counted, then those of a task the label marks.
hits() {
	"$SHIRUDO_BIN" upatch get "$NAME" --json >"$work/get.json" &&
	python3 - "$work/get.json" <<'PY'
import json
import sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
hits = next(m for m in doc["upatch"]["maps"] if m["name"] == "hits")
print(*(int(entry["value"], 0) for entry in hits["entries"]))
PY
}

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	mkdir -p "${TARGET%/*}"
	cp "$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-uprobe-target" "$TARGET"
	test_expect_success 'a load probes and labels a file of the root disk' '
		"$SHIRUDO_BIN" upatch load "$LOAD" &&
		[ -e "$PIN" ] &&
		"$TARGET" &&
		[ "$(hits)" = "1 1" ]
	'
	test_expect_success 'a copy renamed over the file runs without both' '
		cp "$TARGET" "$TARGET.new" &&
		mv "$TARGET.new" "$TARGET" &&
		"$TARGET" &&
		[ "$(hits)" = "1 1" ]
	'
	;;
2)
	restore() {
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
		rm -rf "${TARGET%/*}"
	}
	trap restore EXIT HUP INT TERM
	test_expect_success 'the boot restored the upatch from the initrd' '
		"$SHIRUDO_BIN" status --json >"$work/status.json" &&
		python3 - "$work/status.json" <<'"'"'PY'"'"' &&
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
assert status["tpm"]["bound_in"] == "initrd", status["tpm"]
PY
		[ -e "$PIN" ]
	'
	test_expect_success 'the probe and the label are in the file the boot found' '
		"$TARGET" &&
		[ "$(hits)" = "1 1" ]
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done
