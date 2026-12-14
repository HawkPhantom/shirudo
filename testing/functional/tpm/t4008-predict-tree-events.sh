#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4008 -- attest predict folds the leave of a upatch tree: the event
# covers the tree's ID, the cursor the node left it at and the projection
# root it held there, each of which changes the register, and a leave
# that lacks one of them is refused.

cd "$(dirname "$0")/../.."
. ./test-lib.sh
S=../shirudo
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
$S genkey --keys-dir "$W/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed (OpenSSL without ML-DSA?)"
ROOT=$(printf '%064d' 0 | tr 0 a)
OTHER=$(printf '%064d' 0 | tr 0 b)
LONG=$(printf '%0128d' 0 | tr 0 t)

predict() {
	$S attest predict --json --cert="$W/keys/cert.der" "$@"
}

# A value of attest predict --json, read from standard input.
pfield() {
	python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

after() {
	predict "$@" | pfield register_after_events
}

test_expect_success 'a leave folds its tag, the cursor, the root and the tree ID' '
	predict --event="tree-leave:fleet-base@258=$ROOT" >"$W/out" &&
	boot=$(pfield register_at_boot <"$W/out") &&
	python3 - "$boot" "$ROOT" >"$W/want" <<-\PY &&
	import hashlib, sys
	event = hashlib.sha256(b"shirudo-tree-leave\0" + (258).to_bytes(8, "big") +
	                       bytes.fromhex(sys.argv[2]) + b"fleet-base").digest()
	print(hashlib.sha256(bytes.fromhex(sys.argv[1]) + event).hexdigest())
	PY
	[ "$(pfield register_after_events <"$W/out")" = "$(cat "$W/want")" ]
'

test_expect_success 'the tree, the cursor and the root each change the register' '
	base=$(after --event="tree-leave:fleet-base@258=$ROOT") &&
	[ -n "$base" ] &&
	[ "$(after --event="tree-leave:fleet-canary@258=$ROOT")" != "$base" ] &&
	[ "$(after --event="tree-leave:fleet-base@259=$ROOT")" != "$base" ] &&
	[ "$(after --event="tree-leave:fleet-base@258=$OTHER")" != "$base" ] &&
	[ "$(after --event="tree-leave:fleet-base@258=$ROOT")" = "$base" ]
'

test_expect_success 'a leave is no tree operation of the same numbers' '
	[ "$(after --event="tree:258=$ROOT")" != \
		"$(after --event="tree-leave:t@258=$ROOT")" ]
'

test_expect_success 'a tree left before any operation is a leave at 0' '
	[ -n "$(after --event="tree-leave:fleet-base@0=$ROOT")" ]
'

test_expect_success 'a leave without a tree, a cursor or a root is refused' '
	! predict --event="tree-leave:fleet-base=$ROOT" >/dev/null 2>&1 &&
	! predict --event="tree-leave:@258=$ROOT" >/dev/null 2>&1 &&
	! predict --event="tree-leave:fleet-base@=$ROOT" >/dev/null 2>&1 &&
	! predict --event="tree-leave:fleet-base@-1=$ROOT" >/dev/null 2>&1 &&
	! predict --event="tree-leave:fleet-base@258=abcd" >/dev/null 2>&1 &&
	! predict --event="tree-leave:$LONG@258=$ROOT" >/dev/null 2>&1
'

test_done
