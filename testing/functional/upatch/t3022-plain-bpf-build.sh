#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3022 -- shirudo build --bpf wraps a BPF object in a .upatch with no
# loader and no signature: the header of an unsigned BPF object, then the
# ELF bytes as they were. It signs nothing, so it refuses the key options,
# and upatch info says what the file is instead of describing it.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build
OBJ=../bpf/unload.bpf.o

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -s "$OBJ" ] || test_skip_all "bpf/unload.bpf.o not built (make)"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

test_expect_success 'the object follows a header of type 3 and its digest' '
	"$SHB" --bpf "$OBJ" --name t3022 -o "$WORK/plain.upatch" \
		2>/dev/null &&
	python3 -I - "$WORK/plain.upatch" "$OBJ" <<-PY
	import hashlib, struct, sys
	b = open(sys.argv[1], "rb").read()
	obj = open(sys.argv[2], "rb").read()
	h = struct.unpack_from("<QII256s32s14I", b, 0)
	magic, version, flags, name, digest = h[:5]
	(insns_off, insns_len, sig_off, sig_len, res2, res3, data_off,
	 data_len, log_buf_sz, nr_maps, nr_progs, rodata_off, kind,
	 res1) = h[5:]
	assert magic == 0x53485244554E4150 and version == 1, h
	assert name.rstrip(b"\0") == b"t3022", name
	assert kind == 3, kind
	assert flags == 0 and insns_off == 0 and insns_len == 0, h
	assert sig_off == 0 and sig_len == 0, h
	assert log_buf_sz == 0 and nr_maps == 0 and nr_progs == 0, h
	assert rodata_off == 0 and res1 == 0 and res2 == 0 and res3 == 0, h
	assert data_off == 360 and data_len == len(obj), h
	assert b[360:] == obj
	assert digest == hashlib.sha256(obj).digest()
	PY
'

test_expect_success 'build --bpf refuses --keys-dir, --key and --cert' '
	for opt in --keys-dir --key --cert; do
		rc=0 &&
		"$SHB" --bpf "$OBJ" -o "$WORK/key.upatch" $opt "$WORK" \
			2>"$WORK/err" || rc=$?
		[ "$rc" -eq 2 ] &&
		grep -q "takes a BPF input without" "$WORK/err" &&
		[ ! -e "$WORK/key.upatch" ] || return 1
	done
'

test_expect_success 'upatch info says the file is an unsigned BPF object' '
	rc=0 &&
	"$S" upatch info "$WORK/plain.upatch" >"$WORK/out" 2>"$WORK/err" ||
		rc=$?
	[ "$rc" -eq 1 ] && [ ! -s "$WORK/out" ] &&
	grep -q "plain.upatch is an unsigned BPF object" "$WORK/err"
'

test_done
