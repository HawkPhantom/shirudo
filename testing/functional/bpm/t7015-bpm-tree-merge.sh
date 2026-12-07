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
# tree. bpm tree merge copies what the sources published since the last
# run, in the order the tree names them, each copy with the operation it
# came from, its fixes and its artifact where the source put it, and
# moves the cursors; publishes nothing when nothing is new; copies a
# merged tree into another, through a sealed segment too; copies a
# delete; refuses, with nothing written, an add and a delete of a upatch
# name another source holds live, until that source deletes it, a tree
# that merges none, a source replaced by a shorter tree and one whose
# history was rewritten.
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

# A package of one upatch named $1 with $2 as the rest of its tree entry.
package() {
	mkdir -p "$WORK/$1" &&
	ln -s "$REPO/vendor" "$WORK/$1/vendor" &&
	ln -s "$REPO/bpf" "$WORK/$1/bpf" &&
	printf '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\nchar _license[] SEC("license") = "Dual BSD/GPL";\n\nSEC("fentry/do_nanosleep")\nint BPF_PROG(%s_fn)\n{\n\treturn 0;\n}\n' \
		"$1" >"$WORK/$1/$1.bpf.c" &&
	printf '[package]\nname = "%s"\n\n[[upatches]]\nsource = "%s.bpf.c"\n\n[upatches.tree]\nid = "%s"\n%s' \
		"$1" "$1" "$1" "$2" >"$WORK/$1/Beefile" &&
	( cd "$WORK" && "$S" bpm build "$1" --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2
}

# Append the package $1 to the tree $3 at the repository $2, with $4...
append() {
	pkg=$1 repo=$2 id=$3
	shift 3
	"$S" bpm tree append "$WORK/$pkg-1.0.0.bee" "$repo" --tree-id "$id" \
		--keys-dir "$WORK/keys" "$@" >/dev/null 2>&1
}

# Run merge with $@; its output lands in $WORK/out, its errors in
# $WORK/err.
merge() {
	"$S" bpm tree merge "$@" --keys-dir "$WORK/keys" >"$WORK/out" \
		2>"$WORK/err"
}

# merge refuses with exit status $1 and the message $2, prints nothing on
# standard output and leaves the registry as it was.
merge_refused() {
	status=$1 msg=$2
	shift 2
	registry_sum >"$WORK/before"
	rc=0
	merge "$@" || rc=$?
	[ "$rc" -eq "$status" ] &&
		grep -qF "bpm tree merge: $msg" "$WORK/err" &&
		[ ! -s "$WORK/out" ] &&
		registry_sum | cmp -s - "$WORK/before"
}

# What tree show prints of the repository $1, into $WORK/$2.json.
show() {
	"$S" bpm tree show "$1" --cert "$CERT" >"$WORK/$2.json"
}

# The copies of the document in $WORK/$1.json, one "<seq> <op> <id>
# <tree>:<seq>" a line.
copies() {
	python3 -c '
import json, sys
for o in json.load(open(sys.argv[1]))["document"]["operations"]:
    print(o["seq"], o["op"], o["id"],
          "%s:%d" % (o["from"]["tree_id"], o["from"]["seq"]))' "$WORK/$1.json"
}

test_expect_success 'two more packages, one with fixes' '
	package t7015a "fixes = [\"EXAMPLE-0101\"]
" &&
	package t7015b ""
'

test_expect_success 'tree merge takes its usage errors before it reads a key' '
	merge_refused 2 "takes <repository> and --tree-id <id>" "$C" &&
	merge_refused 2 "--tree-id not/a/name is not a package name" "$C" \
		--tree-id not/a/name &&
	merge_refused 2 "--parent-digest sha256:00 is not sha256:<64 lowercase hex>" \
		"$C" --tree-id c --parent-digest sha256:00
'

test_expect_success 'tree merge has its own help, with examples' '
	out=$("$S" bpm tree merge --help 2>&1) &&
	echo "$out" | grep -q "^usage: shirudo bpm tree merge <repository>" &&
	echo "$out" | grep -q "Runs on the operator host" &&
	echo "$out" | grep -q "^Examples:"
'

test_expect_success 'tree merge extends a merged tree alone' '
	merge_refused 1 "a merges no tree; bpm tree append extends it" \
		"$A" --tree-id a &&
	merge_refused 1 "$C:stable holds tree c, not a" "$C" --tree-id a &&
	merge_refused 1 "oci://$REGISTRY/ns/absent:stable holds no publication" \
		"oci://$REGISTRY/ns/absent" --tree-id absent
'

test_expect_success 'tree merge copies what each source published, in the order of the sources' '
	append t7015b "$B" b &&
	append t7015a "$A" a &&
	show "$A" a && show "$B" b &&
	merge "$C" --tree-id c &&
	grep -qx "oci://$REGISTRY/ns/c:stable sha256:[0-9a-f]\{64\}" "$WORK/out" &&
	show "$C" c &&
	copies c >"$WORK/copies" &&
	printf "%s\n" "1 add t7015 a:1" "2 add t7015a a:2" "3 add t7015b b:1" |
		cmp - "$WORK/copies" &&
	python3 - "$WORK" "$A" "$B" <<'"'"'PY'"'"'
import json, sys
work, A, B = sys.argv[1:]
a, b, c = (json.load(open("%s/%s.json" % (work, t))) for t in "abc")
doc = c["document"]
assert doc["generation"] == 2 and doc["head"] == {"seq": 3}, doc
for op, (src, i) in zip(doc["operations"], ((a, 0), (a, 1), (b, 0))):
    origin = src["document"]["operations"][i]
    assert op["from"]["operation_digest"] == origin["operation_digest"], op
    # The digest covers seq: a copy at another seq has another digest.
    assert (op["operation_digest"] == origin["operation_digest"]) == \
        (op["seq"] == origin["seq"]), op
    for key in ("op", "id", "selector", "artifact"):
        assert op[key] == origin[key], (key, op)
    assert op.get("fixes") == origin.get("fixes"), op
    assert list(op)[-2:] == ["from", "operation_digest"], list(op)
assert doc["operations"][1]["fixes"] == ["EXAMPLE-0101"], doc
assert doc["operations"][0]["artifact"]["repository"] == A, doc
sources = doc["merge"]["sources"]
assert [(s["tree_id"], s["endpoint"], s["seq"]) for s in sources] == \
    [("a", A, 2), ("b", B, 1)], sources
assert sources[0]["manifest_digest"] == a["manifest_digest"], sources
assert sources[1]["manifest_digest"] == b["manifest_digest"], sources
assert all(len(s["history_root"]) == 64 for s in sources), sources
PY
'

test_expect_success 'with nothing new it publishes nothing' '
	registry_sum >"$WORK/before" &&
	merge "$C" --tree-id c &&
	[ ! -s "$WORK/out" ] && [ ! -s "$WORK/err" ] &&
	registry_sum | cmp -s - "$WORK/before"
'

test_expect_success 'a merged tree copies a merged tree' '
	merge "oci://$REGISTRY/ns/d" --tree-id d &&
	show "oci://$REGISTRY/ns/d" d &&
	copies d >"$WORK/copies" &&
	printf "%s\n" "1 add t7015 c:1" "2 add t7015a c:2" "3 add t7015b c:3" |
		cmp - "$WORK/copies" &&
	grep -q "\"fixes\":\[\"EXAMPLE-0101\"\]" "$WORK/d.json"
'

test_expect_success 'a delete is copied, onto the generation --parent-digest names' '
	append t7015 "$A" a --op delete &&
	merge_refused 1 "$C:stable holds publication $(shown "$C" merge >/dev/null; python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"manifest_digest\"])" "$WORK/c.json"), not sha256:$(printf %064d 0)" \
		"$C" --tree-id c --parent-digest "sha256:$(printf %064d 0)" &&
	parent=$(python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"manifest_digest\"])" "$WORK/c.json") &&
	merge "$C" --tree-id c --parent-digest "$parent" &&
	show "$C" c &&
	copies c | tail -n 1 | grep -qx "4 delete t7015 a:3" &&
	[ "$(shown "$C" parent_manifest_digest)" = "$parent" ] &&
	[ "$(shown "$C" generation)" = 3 ]
'

test_expect_success 'an upatch name another source holds live refuses the run' '
	append t7015b "$A" a &&
	append t7015 "$B" b &&
	merge_refused 1 "tree a publishes an add of t7015b at seq 4, and tree b holds t7015b live, at seq 3 of tree c" \
		"$C" --tree-id c
'

test_expect_success 'and is copied once that source deletes it' '
	append t7015b "$B" b --op delete &&
	merge "$C" --tree-id c &&
	show "$C" c &&
	copies c | tail -n 3 >"$WORK/copies" &&
	printf "%s\n" "5 add t7015 b:2" "6 delete t7015b b:3" \
		"7 add t7015b a:4" | cmp - "$WORK/copies"
'

test_expect_success 'a full segment is sealed, and a merge walks back through one' '
	append t7015 "$B" b --op delete &&
	merge "$C" --tree-id c --segment-ops 2 &&
	show "$C" c &&
	[ "$(shown "$C" base | cut -c1-9)" = "{'"'"'seq'"'"': 7" ] &&
	copies c >"$WORK/copies" &&
	echo "8 delete t7015 b:4" | cmp - "$WORK/copies" &&
	"$S" bpm tree show "$C" --cert "$CERT" --walk >/dev/null &&
	merge "oci://$REGISTRY/ns/d" --tree-id d &&
	show "oci://$REGISTRY/ns/d" d &&
	copies d | tail -n 5 >"$WORK/copies" &&
	printf "%s\n" "4 delete t7015 c:4" "5 add t7015 c:5" \
		"6 delete t7015b c:6" "7 add t7015b c:7" "8 delete t7015 c:8" |
		cmp - "$WORK/copies"
'

test_expect_success 'a delete of a name another source holds live refuses the run too' '
	append t7015a "$B" b --op delete &&
	merge_refused 1 "tree b publishes a delete of t7015a at seq 5, and tree a holds t7015a live, at seq 2 of tree c" \
		"$C" --tree-id c
'

test_expect_success 'a source replaced by a shorter tree, or rewritten, is refused' '
	rm "$REG/ns/b/manifests/stable" &&
	create "$B" --tree-id b --keys-dir "$WORK/keys" &&
	append t7015b "$B" b &&
	merge_refused 1 "tree b ends at seq 1, before seq 4 that tree c holds a copy of: the source was replaced" \
		"$C" --tree-id c &&
	append t7015b "$B" b --op delete && append t7015b "$B" b &&
	append t7015b "$B" b --op delete && append t7015b "$B" b &&
	merge_refused 1 "tree b has another history at seq 4 than the one tree c copied: the source was rewritten" \
		"$C" --tree-id c
'

test_done
