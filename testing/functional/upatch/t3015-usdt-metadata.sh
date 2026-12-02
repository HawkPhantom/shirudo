#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3015 -- usdt and usdt.s SEC metadata resolves a probe's sites to ELF
# file offsets with their semaphore offsets and argument specs, gives
# one spec id to identical specs, records the target's machine and GNU
# build ID, and refuses the sections and binaries the builder cannot use.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHB=../tools/shirudo-build/shirudo-build
CHECK=helper/test-upatch-prog-metadata

command -v cc >/dev/null 2>&1 || test_skip_all "no C compiler"
command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v readelf >/dev/null 2>&1 || test_skip_all "no readelf"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -x "$CHECK" ] || test_skip_all "metadata helper not built"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
[ -e ../vendor/libbpf/bpf/usdt.bpf.h ] || test_skip_all "no vendored usdt.bpf.h"

case "$(uname -m)" in
x86_64 | aarch64 | riscv64) ;;
*) test_skip_all "usdt reads x86-64, arm64 and riscv64 binaries only" ;;
esac

# usdt.bpf.h reads the registers of the kernel vmlinux.h describes, which
# need not be the build host's: the metadata is the target binary's alone.
regs=$(sed -n '/^struct pt_regs {/,/^};/p' ../vendor/linux/vmlinux.h)
case "$regs" in
*" r15;"*) arch=x86 ;;
*user_pt_regs*) arch=arm64 ;;
*" epc;"*) arch=riscv ;;
*) test_skip_all "vmlinux.h is of no architecture usdt.bpf.h builds for" ;;
esac

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

T="$WORK/target"
cc -O2 -Wl,--build-id=sha1 -o "$T" fixtures/usdt-target.c ||
	test_skip_all "could not build the usdt target"
cc -O2 -Wl,--build-id=none -o "$WORK/no-build-id" fixtures/usdt-target.c ||
	test_skip_all "could not build the usdt target without a build ID"

# shirudo signs with ML-DSA-87 only (needs OpenSSL >= 3.5 to mint it).
openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3015" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"

case "$SHB" in
/*) B="$SHB" ;;
*)  B="$(pwd)/$SHB" ;;
esac

# write_probe <section>...: one usdt program per section, none without one.
write_probe() {
	{
		printf '%s\n' "// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause" \
			"#define __TARGET_ARCH_$arch" '#include "vmlinux.h"' \
			"#include <bpf/bpf_helpers.h>"
		[ "$1" = nousdt ] && shift || echo "#include <bpf/usdt.bpf.h>"
		echo 'char _license[] SEC("license") = "Dual BSD/GPL";'
		n=0
		for sec in "$@"; do
			n=$((n + 1))
			printf 'SEC("%s")\nint probe%d(struct pt_regs *ctx)\n{\n\treturn 0;\n}\n' \
				"$sec" "$n"
		done
	} >"$WORK/probe.bpf.c"
}

# build_probe <name> <section>...: build the probe into $WORK/<name>.upatch.
build_probe() {
	name=$1
	shift
	write_probe "$@" &&
	( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/$name.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name "$name" --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >"$WORK/$name.log" 2>&1
}

# file_offset <vaddr>: the file offset of a virtual address of the target.
file_offset() {
	readelf -lW "$T" | while read -r type off vaddr paddr filesz rest; do
		[ "$type" = LOAD ] || continue
		if [ $(($1)) -ge $((vaddr)) ] && [ $(($1)) -lt $((vaddr + filesz)) ]; then
			printf '0x%x\n' $(($1 - vaddr + off))
		fi
	done
}

# note <name> <field> <nth>: a field of the nth note of test:<name>.
note() {
	readelf -n "$T" | awk -v want="$1" -v field="$2" -v nth="$3" '
		/Name:/ { hit = ($2 == want) }
		hit && /Location:/ && ++seen == nth {
			gsub(",", "")
			for (i = 1; i < NF; i++)
				if ($i == field ":")
					print $(i + 1)
		}'
}

test_expect_success 'a usdt probe records its site, semaphore and args' '
	build_probe hit "usdt/$T:test:hit" &&
	"$CHECK" "$WORK/hit.upatch" usdt "$T" >"$WORK/hit.out" &&
	site=$(file_offset "$(note hit Location 1)") &&
	sem=$(file_offset "$(note hit Semaphore 1)") &&
	[ -n "$site" ] && [ -n "$sem" ] &&
	grep -q "^prog test:hit machine=[0-9]* sites=1 specs=1$" "$WORK/hit.out" &&
	grep "^site " "$WORK/hit.out" >"$WORK/hit.site" &&
	grep -q "^site $site sem=$sem spec=0 args=4: " "$WORK/hit.site" &&
	grep -q " 4s@1:[0-9]*:0:0:0 8u@1:[0-9]*:0:0:0 4s@2:[0-9]*:0:0:-\{0,1\}[0-9]* 4u@0:0:0:0:7$" \
		"$WORK/hit.site"
'

test_expect_success 'two sites with one spec share its id, without a semaphore' '
	build_probe twice "usdt.s/$T:test:twice" &&
	"$CHECK" "$WORK/twice.upatch" usdt "$T" >"$WORK/twice.out" &&
	first=$(file_offset "$(note twice Location 1)") &&
	second=$(file_offset "$(note twice Location 2)") &&
	grep -q "^prog test:twice machine=[0-9]* sites=2 specs=1$" "$WORK/twice.out" &&
	grep -q "^site $first sem=0x0 spec=0 args=1: 4u@0:0:0:0:5$" "$WORK/twice.out" &&
	grep -q "^site $second sem=0x0 spec=0 args=1: 4u@0:0:0:0:5$" "$WORK/twice.out"
'

test_expect_success 'two usdt programs share one spec table' '
	build_probe both "usdt/$T:test:hit" "usdt/$T:test:twice" &&
	"$CHECK" "$WORK/both.upatch" usdt "$T" >"$WORK/both.out" &&
	grep -q "^prog test:hit machine=[0-9]* sites=1 specs=2$" "$WORK/both.out" &&
	grep -q "^prog test:twice machine=[0-9]* sites=2 specs=2$" "$WORK/both.out" &&
	grep -q "^site .* spec=0 args=4: " "$WORK/both.out" &&
	[ "$(grep -c "^site .* spec=1 args=1: 4u@0:0:0:0:5$" "$WORK/both.out")" = 2 ]
'

test_expect_success 'a probe the binary does not have is refused' '
	! build_probe missing "usdt/$T:test:nope" &&
	grep -q "usdt probe .test:nope. not found in" "$WORK/missing.log"
'

test_expect_success 'a binary without a GNU build ID is refused' '
	! build_probe no-id "usdt/$WORK/no-build-id:test:hit" &&
	grep -q "or the ELF has no GNU build ID" "$WORK/no-id.log"
'

test_expect_success 'a relative path or a probe without provider and name is refused' '
	! build_probe relative "usdt/target:test:hit" &&
	grep -q "invalid usdt section" "$WORK/relative.log" &&
	! build_probe no-name "usdt/$T:test" &&
	grep -q "invalid usdt section" "$WORK/no-name.log" &&
	! build_probe no-provider "usdt/$T::hit" &&
	grep -q "invalid usdt section" "$WORK/no-provider.log" &&
	! build_probe extra "usdt/$T:test:hit:x" &&
	grep -q "invalid usdt section" "$WORK/extra.log"
'

test_expect_success 'usdt without a probe and other usdt forms are refused' '
	! build_probe bare usdt &&
	grep -q "unsupported usdt section" "$WORK/bare.log" &&
	! build_probe empty usdt/ &&
	grep -q "unsupported usdt section" "$WORK/empty.log" &&
	! build_probe multi "usdt.multi/$T:test:hit" &&
	grep -q "unsupported usdt section" "$WORK/multi.log"
'

test_expect_success 'a usdt program without usdt.bpf.h is refused' '
	! build_probe no-header nousdt "usdt/$T:test:hit" &&
	grep -q "usdt programs need map __bpf_usdt_specs" "$WORK/no-header.log"
'

test_done
