#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3131 -- a target refuses the unsigned BPF object of shirudo build
# --bpf. upatch load stops in its parse phase as parser_rejected and pins,
# archives and measures nothing. Root who loads the object's program with
# bpf() is refused by the LSM, as for any program that is not a signed
# loader.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-plain-bpf
PLAIN="$FIXTURES/$NAME.upatch"
EVENTLOG=/var/lib/shirudo/eventlog
[ -s "$PLAIN" ] || test_skip_all "missing fixture $PLAIN"
[ -s "$EVENTLOG" ] || test_skip_all "no eventlog at $EVENTLOG"
W=$(mktemp -d) || test_skip_all "cannot make a scratch directory"
trap 'rm -rf "$W"' EXIT

# The counter $1 (or "total") from status --json.
counter() {
	"$SHIRUDO_BIN" status --json | python3 -I -c '
import json, sys
d = json.load(sys.stdin)["tamper_attempts"]
print(d["total"] if sys.argv[1] == "total" else d["counters"][sys.argv[1]])
' "$1"
}

# BPF_PROG_LOAD of the program the object carries, as root would try it
# without shirudo: prints "loaded" or "errno=<n>".
LOAD='
import ctypes, os, struct, sys

elf = open(sys.argv[1], "rb").read()[360:]
shoff, = struct.unpack_from("<Q", elf, 0x28)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x3A)

def section(i):
    return struct.unpack_from("<IIQQQQ", elf, shoff + i * shentsize)

names = section(shstrndx)[4]
for i in range(shnum):
    name, _, _, _, off, size = section(i)
    end = elf.index(b"\0", names + name)
    if elf[names + name:end] == b"fentry/do_nanosleep":
        insns = ctypes.create_string_buffer(elf[off:off + size], size)
        break
else:
    sys.exit("no fentry/do_nanosleep section")
license = ctypes.create_string_buffer(b"Dual BSD/GPL")
# prog_type BPF_PROG_TYPE_TRACING, expected_attach_type BPF_TRACE_FENTRY
packed = struct.pack("<IIQQIIQII16sII", 26, size // 8,
                     ctypes.addressof(insns), ctypes.addressof(license),
                     0, 0, 0, 0, 0, b"", 0, 24)
attr = ctypes.create_string_buffer(packed, len(packed))
nr = {"x86_64": 321, "aarch64": 280, "riscv64": 280}[os.uname().machine]
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.syscall(ctypes.c_long(nr), ctypes.c_int(5), attr,
                  ctypes.c_uint(len(packed)))
print("loaded" if fd >= 0 else "errno=%d" % ctypes.get_errno())
'

wc -l <"$EVENTLOG" >"$W/events"
counter total >"$W/tamper"

test_expect_success 'upatch load refuses it in the parse phase' '
	rc=0 &&
	"$SHIRUDO_BIN" upatch load "$PLAIN" --report=- >"$W/report" \
		2>"$W/err" || rc=$?
	[ "$rc" -eq 1 ] &&
	grep -q "$NAME.upatch is an unsigned BPF object" "$W/err" &&
	[ "$(report_field phase <"$W/report")" = parse ] &&
	[ "$(report_field category <"$W/report")" = parser_rejected ] &&
	[ "$(report_field errno_name <"$W/report")" = ENOEXEC ]
'

test_expect_success 'the refused load pins, archives and measures nothing' '
	[ ! -e "/run/shirudo/bpffs/upatches/$NAME" ] &&
	[ ! -e "/var/lib/shirudo/upatches/$NAME.upatch" ] &&
	! "$SHIRUDO_BIN" upatch list --json | grep -q "$NAME" &&
	[ "$(wc -l <"$EVENTLOG")" = "$(cat "$W/events")" ] &&
	[ "$(counter total)" = "$(cat "$W/tamper")" ]
'

test_expect_success 'its program loaded with bpf() is refused as LoadNotLoader' '
	before=$(counter LoadNotLoader) &&
	[ "$(python3 -I -c "$LOAD" "$PLAIN")" = "errno=13" ] &&
	[ "$(counter LoadNotLoader)" -gt "$before" ]
'

test_done
