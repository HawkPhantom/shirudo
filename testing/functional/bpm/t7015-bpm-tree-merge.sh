#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7015 -- bpm tree create --merge-from publishes a merged tree: a first
# generation that names its sources, each with a cursor at 0, which bpm
# tree show verifies and prints. It refuses a source that is not
# <repository>#<tree-id>, one named twice, the tree itself, a source
# the reference does not hold, one that holds another tree or that
# another key signed, and one that merges the new tree in turn, each
# without writing to the registry. bpm tree append refuses a merged
# tree.
# Needs clang, shirudo-build, python3 and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
case "$SHB" in
/*) B="$SHB" ;;
*)  B="$REPO/${SHB#../}" ;;
esac
S="$REPO/shirudo"

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 &&
	"$S" genkey --keys-dir "$WORK/other" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"
CERT="$WORK/keys/cert.der"

export SHIRUDO_BUILD="$B" BPM_OCI_SCHEME=http
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

mkdir -p "$WORK/t7015" &&
ln -s "$REPO/vendor" "$WORK/t7015/vendor" &&
ln -s "$REPO/bpf" "$WORK/t7015/bpf" &&
printf '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\nchar _license[] SEC("license") = "Dual BSD/GPL";\n\nSEC("fentry/do_nanosleep")\nint BPF_PROG(t7015_fn)\n{\n\treturn 0;\n}\n' \
	>"$WORK/t7015/t7015.bpf.c" &&
printf '[package]\nname = "t7015"\n\n[[upatches]]\nsource = "t7015.bpf.c"\n\n[upatches.tree]\nid = "t7015"\n' \
	>"$WORK/t7015/Beefile" ||
	test_skip_all "cannot write the package sources"

test_expect_success 'bpm build packages a upatch with a tree entry' '
	( cd "$WORK" && "$S" bpm build t7015 --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2 &&
	test -s "$WORK/t7015-1.0.0.bee"
'
[ -s "$WORK/t7015-1.0.0.bee" ] || test_done

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
REG="$WORK/registry"
python3 ./helper/test-oci-registry.py --root "$REG" --port "$PORT" --writable \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done
REGISTRY="127.0.0.1:$PORT"
A="oci://$REGISTRY/ns/a"
B="oci://$REGISTRY/ns/b"
C="oci://$REGISTRY/ns/c"

# A digest of every file of the registry, to show that a refusal writes
# none.
registry_sum() {
	(cd "$REG" && find . -type f | LC_ALL=C sort | xargs sha256sum)
}

# Run create with $@; its output lands in $WORK/out, its errors in
# $WORK/err.
create() {
	"$S" bpm tree create "$@" >"$WORK/out" 2>"$WORK/err"
}

# create refuses with exit status $1 and the message $2, prints nothing
# on standard output and leaves the registry as it was.
refused() {
	status=$1 msg=$2
	shift 2
	registry_sum >"$WORK/before"
	rc=0
	create "$@" || rc=$?
	[ "$rc" -eq "$status" ] &&
		grep -qF "bpm tree create: $msg" "$WORK/err" &&
		[ ! -s "$WORK/out" ] &&
		registry_sum | cmp -s - "$WORK/before"
}

# A field of the document tree show prints for the repository $1, as
# Python prints it.
shown() {
	"$S" bpm tree show "$1" --cert "$CERT" | python3 -c '
import json, sys
print(json.load(sys.stdin)["document"].get(sys.argv[1]))' "$2"
}


test_expect_success 'the trees to merge exist first' '
	create "$A" --tree-id a --keys-dir "$WORK/keys" &&
	create "$B" --tree-id b --keys-dir "$WORK/keys" &&
	create "oci://$REGISTRY/ns/foreign" --tree-id foreign \
		--keys-dir "$WORK/other"
'

test_expect_success 'tree create takes a malformed --merge-from as a usage error' '
	refused 2 "--merge-from $A is not <repository>#<tree-id>" "$C" \
		--tree-id c --merge-from "$A" &&
	refused 2 "--merge-from #a is not <repository>#<tree-id>" "$C" \
		--tree-id c --merge-from "#a" &&
	refused 2 "--merge-from $A#not/a/name is not <repository>#<tree-id>" \
		"$C" --tree-id c --merge-from "$A#not/a/name"
'

test_expect_success 'a source is another tree, named once, at an oci:// repository' '
	refused 1 "tree c cannot merge itself" "$C" --tree-id c \
		--merge-from "$C#c" --keys-dir "$WORK/keys" &&
	refused 1 "--merge-from names tree a twice" "$C" --tree-id c \
		--merge-from "$A#a" --merge-from "$A#a" --keys-dir "$WORK/keys" &&
	refused 1 "the repository of --merge-from $REGISTRY/ns/a#a must be oci://registry/repository" \
		"$C" --tree-id c --merge-from "$REGISTRY/ns/a#a" \
		--keys-dir "$WORK/keys"
'

test_expect_success 'a source holds the tree named, signed by the key of the merged tree' '
	refused 1 "cannot read tree absent at oci://$REGISTRY/ns/absent:stable" \
		"$C" --tree-id c --merge-from "oci://$REGISTRY/ns/absent#absent" \
		--keys-dir "$WORK/keys" &&
	refused 1 "$A:stable holds tree a, not b" "$C" --tree-id c \
		--merge-from "$A#b" --keys-dir "$WORK/keys" &&
	refused 1 "cannot read tree foreign at oci://$REGISTRY/ns/foreign:stable with the certificate of tree c" \
		"$C" --tree-id c --merge-from "$A#a" \
		--merge-from "oci://$REGISTRY/ns/foreign#foreign" \
		--keys-dir "$WORK/keys"
'

test_expect_success 'tree create --merge-from signs the sources, each with a cursor at 0' '
	create "$C" --tree-id c --merge-from "$A#a" --merge-from "$B#b" \
		--accept-from a --keys-dir "$WORK/keys" &&
	"$S" bpm tree show "$C" --cert "$CERT" >"$WORK/show.json" &&
	python3 - "$WORK/show.json" "$A" "$B" <<'"'"'PY'"'"'
import json, sys
doc = json.load(open(sys.argv[1]))["document"]
assert doc == {"schema": 1, "tree_id": "c", "generation": 1,
               "accepts": ["a"],
               "merge": {"sources": [
                   {"tree_id": "a", "endpoint": sys.argv[2], "seq": 0},
                   {"tree_id": "b", "endpoint": sys.argv[3], "seq": 0}]},
               "base": {"seq": 0}, "operations": [],
               "head": {"seq": 0}}, doc
PY
'

test_expect_success 'a merged tree is a source of another' '
	create "oci://$REGISTRY/ns/d" --tree-id d --merge-from "$C#c" \
		--keys-dir "$WORK/keys" &&
	[ "$(shown "oci://$REGISTRY/ns/d" merge)" = \
		"{'"'"'sources'"'"': [{'"'"'tree_id'"'"': '"'"'c'"'"', '"'"'endpoint'"'"': '"'"'$C'"'"', '"'"'seq'"'"': 0}]}" ]
'

test_expect_success 'a tree that one of its sources merges is refused, at any depth' '
	refused 1 "tree c merges tree a, which would merge it in turn" \
		"oci://$REGISTRY/ns/a-again" --tree-id a --merge-from "$C#c" \
		--keys-dir "$WORK/keys" &&
	refused 1 "tree c merges tree b, which would merge it in turn" \
		"oci://$REGISTRY/ns/b-again" --tree-id b \
		--merge-from "oci://$REGISTRY/ns/d#d" --keys-dir "$WORK/keys"
'

test_expect_success 'tree append refuses a merged tree' '
	registry_sum >"$WORK/before" &&
	! "$S" bpm tree append "$WORK/t7015-1.0.0.bee" "$C" --tree-id c \
		--keys-dir "$WORK/keys" >"$WORK/out" 2>"$WORK/err" &&
	grep -qF "bpm tree append: c is a merged tree, which takes its operations from the trees it merges" \
		"$WORK/err" &&
	[ ! -s "$WORK/out" ] &&
	registry_sum | cmp -s - "$WORK/before"
'

test_expect_success 'and still extends its sources' '
	"$S" bpm tree append "$WORK/t7015-1.0.0.bee" "$A" --tree-id a \
		--keys-dir "$WORK/keys" >/dev/null 2>&1 &&
	[ "$(shown "$A" head)" = "{'"'"'seq'"'"': 1}" ] &&
	[ "$(shown "$A" merge)" = None ]
'

test_done
