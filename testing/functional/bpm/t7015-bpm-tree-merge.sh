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
# delete; takes once what two sources hold alike; refuses, with nothing
# written, sources that differ on a upatch for a node both select, a tree
# that merges none, a source replaced by a shorter tree and one whose
# history was rewritten. It takes two payloads of one upatch name when
# no node is selected by both, and a source whose snapshot keeps the
# delete of a build it replaced on some nodes beside one that holds the
# new build. A node of any site follows a run that deletes what the tree
# holds of a name and takes it again, as the deletes start from the
# newest add. Deciding on classes of nodes, it takes once a canary one
# source took back beside a source that never ran it, and an add again
# after a delete beside the add alone, and refuses an add for both sites
# beside an add for each; past 4,096 classes it compares operations and
# refuses the add again.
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

# A package of one upatch named $1 with $2 as the rest of its tree entry,
# named $3 when another package holds that upatch too. With $4 its
# program takes that word in its name, which gives another payload.
package() {
	pkg=${3:-$1}
	mkdir -p "$WORK/$pkg" &&
	ln -s "$REPO/vendor" "$WORK/$pkg/vendor" &&
	ln -s "$REPO/bpf" "$WORK/$pkg/bpf" &&
	printf '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\nchar _license[] SEC("license") = "Dual BSD/GPL";\n\nSEC("fentry/do_nanosleep")\nint BPF_PROG(%s_fn)\n{\n\treturn 0;\n}\n' \
		"$1${4:+_$4}" >"$WORK/$pkg/$1.bpf.c" &&
	printf '[package]\nname = "%s"\n\n[[upatches]]\nsource = "%s.bpf.c"\n\n[upatches.tree]\nid = "%s"\n%s' \
		"$pkg" "$1" "$1" "$2" >"$WORK/$pkg/Beefile" &&
	( cd "$WORK" && "$S" bpm build "$pkg" --version 1.0.0 \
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

# The operations of the document in $WORK/$1.json, one "<seq> <op> <id>
# <tree>:<seq>" a line, "-" for the last of a delete the merge made.
copies() {
	python3 -c '
import json, sys
for o in json.load(open(sys.argv[1]))["document"]["operations"]:
    print(o["seq"], o["op"], o["id"],
          "%s:%d" % (o["from"]["tree_id"], o["from"]["seq"])
          if "from" in o else "-")' "$WORK/$1.json"
}

# The cursor of the source $2 in the document of $WORK/$1.json.
cursor() {
	python3 -c '
import json, sys
for s in json.load(open(sys.argv[1]))["document"]["merge"]["sources"]:
    if s["tree_id"] == sys.argv[2]:
        print(s["seq"])' "$WORK/$1.json" "$2"
}

SITE='\n[upatches.tree.selector.labels]\nsite = '
test_expect_success 'more packages, one with fixes, three of one upatch' '
	package t7015a "fixes = [\"EXAMPLE-0101\"]
" &&
	package t7015b "" &&
	package t7015x "" x-all &&
	package t7015x "$(printf "$SITE[\"a\"]\n")
" x-site-a &&
	package t7015x "$(printf "$SITE[\"b\"]\n")
" x-site-b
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

test_expect_success 'tree merge copies what its sources hold, by name' '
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

test_expect_success 'what a source deleted the merge deletes, onto the generation --parent-digest names' '
	append t7015 "$A" a --op delete &&
	merge_refused 1 "$C:stable holds publication $(shown "$C" merge >/dev/null; python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"manifest_digest\"])" "$WORK/c.json"), not sha256:$(printf %064d 0)" \
		"$C" --tree-id c --parent-digest "sha256:$(printf %064d 0)" &&
	parent=$(python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"manifest_digest\"])" "$WORK/c.json") &&
	merge "$C" --tree-id c --parent-digest "$parent" &&
	show "$C" c && show "$A" a &&
	copies c | tail -n 1 | grep -qx "4 delete t7015 -" &&
	[ "$(shown "$C" parent_manifest_digest)" = "$parent" ] &&
	[ "$(shown "$C" generation)" = 3 ] &&
	[ "$(cursor c a)" = 3 ] &&
	python3 - "$WORK" <<'"'"'PY'"'"'
import json, sys
a, c = (json.load(open("%s/%s.json" % (sys.argv[1], t))) for t in "ac")
made, own = c["document"]["operations"][-1], a["document"]["operations"][-1]
# The directive found under the tag of the add is the one a signed.
assert made["artifact"] == own["artifact"], (made, own)
assert made["selector"] == own["selector"], (made, own)
PY
'

test_expect_success 'an operation two sources hold alike is taken once' '
	append t7015b "$A" a &&
	registry_sum >"$WORK/before" &&
	merge "$C" --tree-id c &&
	[ ! -s "$WORK/out" ] && [ ! -s "$WORK/err" ] &&
	registry_sum | cmp -s - "$WORK/before"
'

test_expect_success 'and stays while one of them holds it' '
	append t7015b "$B" b --op delete &&
	registry_sum >"$WORK/before" &&
	merge "$C" --tree-id c &&
	[ ! -s "$WORK/out" ] &&
	registry_sum | cmp -s - "$WORK/before"
'

test_expect_success 'two sources that hold one upatch for a node both select are refused, whichever is named first' '
	append x-all "$A" a &&
	append x-site-a "$B" b &&
	show "$A" a && show "$B" b &&
	msg="tree a at seq $(shown "$A" head | tr -dc 0-9) and tree b at seq $(shown "$B" head | tr -dc 0-9) both hold t7015x for a node both select" &&
	merge_refused 1 "$msg" "$C" --tree-id c &&
	create "oci://$REGISTRY/ns/e" --tree-id e --merge-from "$B#b" \
		--merge-from "$A#a" --keys-dir "$WORK/keys" &&
	merge_refused 1 "$msg" "oci://$REGISTRY/ns/e" --tree-id e
'

test_expect_success 'and both taken once no node is selected by both' '
	append x-all "$A" a --op delete &&
	append x-site-b "$A" a &&
	merge "$C" --tree-id c &&
	show "$C" c && show "$A" a && show "$B" b &&
	copies c | tail -n 2 >"$WORK/copies" &&
	printf "%s\n" "5 add t7015x a:$(shown "$A" head | tr -dc 0-9)" \
		"6 add t7015x b:$(shown "$B" head | tr -dc 0-9)" |
		cmp - "$WORK/copies" &&
	merge "oci://$REGISTRY/ns/e" --tree-id e &&
	show "oci://$REGISTRY/ns/e" e &&
	python3 - "$WORK" <<'"'"'PY'"'"'
import json, sys
c, e = (json.load(open("%s/%s.json" % (sys.argv[1], t))) for t in "ce")
def held(doc):
    return [(o["op"], o["id"], o["selector"],
             o["artifact"]["payload_sha256"])
            for o in doc["document"]["operations"]]
# e names its sources the other way round and holds the same union.
assert held(e) == held(c)[1:3] + held(c)[4:], (held(e), held(c))
assert [o["from"]["tree_id"] for o in e["document"]["operations"]] == \
    ["a", "a", "a", "b"], e
PY
'

test_expect_success 'what the tree holds of a name that changed is deleted and taken again' '
	append x-site-a "$B" b --op delete &&
	append x-site-b "$B" b &&
	merge "$C" --tree-id c &&
	show "$C" c && show "$A" a &&
	copies c | tail -n 3 >"$WORK/copies" &&
	printf "%s\n" "7 delete t7015x -" "8 delete t7015x -" \
		"9 add t7015x a:$(shown "$A" head | tr -dc 0-9)" |
		cmp - "$WORK/copies" &&
	python3 - "$WORK/c.json" <<'"'"'PY'"'"'
import json, sys
ops = json.load(open(sys.argv[1]))["document"]["operations"]
# Each delete goes to the nodes of the add it unloads, the newest first.
assert [o["selector"] for o in ops[6:8]] == [o["selector"] for o in ops[5:3:-1]], ops
PY
'

test_expect_success 'a full segment is sealed, and a merge reads a source from its snapshot' '
	append t7015a "$A" a --op delete &&
	merge "$C" --tree-id c --segment-ops 2 &&
	show "$C" c &&
	[ "$(shown "$C" base | cut -c1-9)" != "{'"'"'seq'"'"': 0" ] &&
	"$S" bpm tree show "$C" --cert "$CERT" --walk >/dev/null &&
	merge "oci://$REGISTRY/ns/d" --tree-id d &&
	show "oci://$REGISTRY/ns/d" d &&
	"$S" bpm tree show "$C" --cert "$CERT" --walk >"$WORK/c.walk" &&
	"$S" bpm tree show "oci://$REGISTRY/ns/d" --cert "$CERT" --walk \
		>"$WORK/d.walk" &&
	PYTHONPATH="$PWD/helper" PYTHONDONTWRITEBYTECODE=1 python3 - "$WORK" <<'"'"'PY'"'"'
import json, sys
from tree_snapshot_rule import in_effect
def ops(name):
    out = []
    for line in open("%s/%s.walk" % (sys.argv[1], name)):
        out += json.loads(line)["document"]["operations"]
    return sorted(out, key=lambda o: o["seq"])
def held(name):
    return sorted((o["op"], o["id"], json.dumps(o["selector"], sort_keys=True),
                   o["artifact"]["payload_sha256"]) for o in in_effect(ops(name)))
assert held("d") == held("c"), (held("d"), held("c"))
assert held("c"), "the merged tree holds nothing"
PY
'

test_expect_success 'a source replaced by a shorter tree, or rewritten, is refused' '
	at=$(cursor c b) &&
	rm "$REG/ns/b/manifests/stable" &&
	create "$B" --tree-id b --keys-dir "$WORK/keys" &&
	append t7015b "$B" b &&
	merge_refused 1 "tree b ends at seq 1, before seq $at where tree c read it: the source was replaced" \
		"$C" --tree-id c &&
	i=1 &&
	while [ "$i" -lt "$at" ]; do
		append t7015b "$B" b --op delete && append t7015b "$B" b &&
			i=$((i + 2)) || return 1
	done &&
	merge_refused 1 "tree b has another history at seq $at than the one tree c read: the source was rewritten" \
		"$C" --tree-id c
'

# The two builds differ in their program's name, so in their payload.
test_expect_success 'two payloads of one upatch are both taken when no node is selected by both' '
	package t7015y "$(printf "$SITE[\"a\"]\n")
" y-site-a &&
	package t7015y "$(printf "$SITE[\"b\"]\n")
" y-site-b other &&
	P="oci://$REGISTRY/ns/p" && Q="oci://$REGISTRY/ns/q" &&
	R="oci://$REGISTRY/ns/r" &&
	append y-site-a "$P" p &&
	append y-site-b "$Q" q &&
	create "$R" --tree-id r --merge-from "$Q#q" --merge-from "$P#p" \
		--keys-dir "$WORK/keys" &&
	merge "$R" --tree-id r &&
	show "$R" r &&
	python3 - "$WORK/r.json" <<'"'"'PY'"'"'
import json, sys
ops = json.load(open(sys.argv[1]))["document"]["operations"]
assert [(o["seq"], o["op"], o["id"], o["selector"]["labels"]["site"],
         o["from"]["tree_id"]) for o in ops] == [
    (1, "add", "t7015y", ["a"], "p"), (2, "add", "t7015y", ["b"], "q")], ops
assert ops[0]["artifact"]["payload_sha256"] != \
    ops[1]["artifact"]["payload_sha256"], ops
PY
'

# r holds the build of p and the build of q; p holds one of the two.
test_expect_success 'a merged tree named as a source is taken by the parts of its sources' '
	P="oci://$REGISTRY/ns/p" && R="oci://$REGISTRY/ns/r" &&
	Z="oci://$REGISTRY/ns/z" &&
	create "$Z" --tree-id z --merge-from "$R#r" --merge-from "$P#p" \
		--keys-dir "$WORK/keys" &&
	merge "$Z" --tree-id z &&
	show "$Z" z &&
	copies z >"$WORK/copies" &&
	printf "%s\n" "1 add t7015y p:1" "2 add t7015y r:2" |
		cmp - "$WORK/copies"
'

# The snapshot of i keeps the delete of z-old, as it holds z-a before it,
# though no node of site b has anything of i to unload then.
test_expect_success 'a source that replaced a build has a union with one that holds the new build' '
	package t7015z "$(printf "$SITE[\"a\"]\n")
" z-a one &&
	package t7015z "$(printf "$SITE[\"b\"]\n")
" z-old two &&
	package t7015z "$(printf "$SITE[\"b\"]\n")
" z-new three &&
	I="oci://$REGISTRY/ns/i" && J="oci://$REGISTRY/ns/j" &&
	K="oci://$REGISTRY/ns/k" &&
	append z-a "$I" i && append z-old "$I" i &&
	append z-old "$I" i --op delete && append z-new "$I" i &&
	append z-new "$J" j &&
	create "$K" --tree-id k --merge-from "$I#i" --merge-from "$J#j" \
		--keys-dir "$WORK/keys" &&
	merge "$K" --tree-id k &&
	show "$K" k &&
	copies k >"$WORK/copies" &&
	printf "%s\n" "1 add t7015z i:1" "2 add t7015z i:4" |
		cmp - "$WORK/copies"
'

# Package the sources of the package $1 again as $1-$2, for the nodes the
# lines $3 of a labels table select. Built in the same directory, its
# upatch has the same payload.
relabel() {
	cp "$WORK/$1/Beefile" "$WORK/$1.beefile" &&
	mv "$WORK/$1-1.0.0.bee" "$WORK/$1.bee" &&
	printf '\n[upatches.tree.selector.labels]\n%s\n' "$3" \
		>>"$WORK/$1/Beefile" &&
	( cd "$WORK" && "$S" bpm build "$1" --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2 &&
	mv "$WORK/$1-1.0.0.bee" "$WORK/$1-$2-1.0.0.bee" &&
	mv "$WORK/$1.bee" "$WORK/$1-1.0.0.bee" &&
	mv "$WORK/$1.beefile" "$WORK/$1/Beefile"
}

# The payload a node of site $2 holds of the one upatch in the document of
# $WORK/$1.json, followed from its first operation. Fails where the sync of
# the node would stop: at an add over another payload, and at a directive
# that unloads another payload than the one it holds.
follow() {
	python3 - "$WORK/$1.json" "$2" "$REG" "$S" <<-\PY
	import json, subprocess, sys
	path, site, registry, shirudo = sys.argv[1:]
	held = None
	for op in json.load(open(path))["document"]["operations"]:
	    labels = op.get("selector", {}).get("labels", {})
	    if site not in labels.get("site", [site]):
	        continue
	    artifact = op["artifact"]
	    blob = "%s/%s/blobs/%s" % (
	        registry, artifact["repository"].split("/", 3)[3],
	        artifact["layer_digest"])
	    info = json.loads(subprocess.run(
	        [shirudo, "upatch", "info", blob, "--json"],
	        check=True, capture_output=True).stdout)
	    add = op["op"] == "add"
	    payload = info["payload_sha256" if add else "unload_payload_sha256"]
	    if held not in (None, payload):
	        sys.exit("seq %d: %s of %s over %s" % (
	            op["seq"], op["op"], payload[:12], held[:12]))
	    held = payload if add else None
	print(held)
	PY
}

# n holds v everywhere but on site a, which went from v-two to v-three. The
# delete of v that the merge makes reaches site a as well, where the node
# holds v-two until the delete of that one.
test_expect_success 'a node of any site follows a merge that takes a name again' '
	package t7015v "" v one && relabel v a "site = [\"a\"]" &&
	package t7015v "$(printf "$SITE[\"a\"]\n")
" v-two two &&
	package t7015v "$(printf "$SITE[\"a\"]\n")
" v-three three &&
	N="oci://$REGISTRY/ns/n" && O="oci://$REGISTRY/ns/o" &&
	append v "$N" n && append v-a "$N" n --op delete &&
	append v-two "$N" n &&
	create "$O" --tree-id o --merge-from "$N#n" --keys-dir "$WORK/keys" &&
	merge "$O" --tree-id o &&
	append v-two "$N" n --op delete && append v-three "$N" n &&
	merge "$O" --tree-id o &&
	show "$N" n && show "$O" o &&
	copies o | sed -n "4,6p" >"$WORK/copies" &&
	printf "%s\n" "4 delete t7015v -" "5 delete t7015v -" \
		"6 add t7015v n:1" | cmp - "$WORK/copies" &&
	for site in a b; do
		follow n "$site" >"$WORK/source" &&
		follow o "$site" >"$WORK/merged" &&
		cmp "$WORK/source" "$WORK/merged" || return 1
	done &&
	[ "$(follow o a)" != "$(follow o b)" ]
'

# f and g hold w on every node but those of site a, and g ran w-two there
# as a canary and took it back: no node loads w from one and not the other.
test_expect_success 'a canary one source took back is taken once, from the lower tree ID' '
	package t7015w "" w one && relabel w a "site = [\"a\"]" &&
	package t7015w "$(printf "$SITE[\"a\"]\n")
" w-two two &&
	F="oci://$REGISTRY/ns/f" && G="oci://$REGISTRY/ns/g" &&
	H="oci://$REGISTRY/ns/h" &&
	append w "$F" f && append w-a "$F" f --op delete &&
	append w "$G" g && append w-a "$G" g --op delete &&
	append w-two "$G" g && append w-two "$G" g --op delete &&
	create "$H" --tree-id h --merge-from "$G#g" --merge-from "$F#f" \
		--keys-dir "$WORK/keys" &&
	merge "$H" --tree-id h &&
	show "$F" f && show "$G" g && show "$H" h &&
	copies h >"$WORK/copies" &&
	printf "%s\n" "1 add t7015w f:1" "2 delete t7015w f:2" |
		cmp - "$WORK/copies" &&
	for site in a b c; do
		follow f "$site" >"$WORK/source" &&
		follow g "$site" | cmp - "$WORK/source" &&
		follow h "$site" | cmp - "$WORK/source" || return 1
	done
'

# l takes w again on the nodes of site a, which m never left.
test_expect_success 'an add again after a delete is taken as the add alone' '
	L="oci://$REGISTRY/ns/l" && M="oci://$REGISTRY/ns/m" &&
	Y="oci://$REGISTRY/ns/y" &&
	append w "$L" l && append w-a "$L" l --op delete &&
	append w "$L" l && append w "$M" m &&
	create "$Y" --tree-id y --merge-from "$M#m" --merge-from "$L#l" \
		--keys-dir "$WORK/keys" &&
	merge "$Y" --tree-id y &&
	show "$L" l && show "$M" m && show "$Y" y &&
	copies y >"$WORK/copies" &&
	printf "%s\n" "1 add t7015w l:1" "2 delete t7015w l:2" \
		"3 add t7015w l:3" | cmp - "$WORK/copies" &&
	for site in a b c; do
		follow m "$site" >"$WORK/source" &&
		follow l "$site" | cmp - "$WORK/source" &&
		follow y "$site" | cmp - "$WORK/source" || return 1
	done
'

# t adds u for the nodes of both sites in one operation, u in one for each
# site: no part of u loads u on the nodes t loads it on.
test_expect_success 'an add for both sites beside an add for each site is refused' '
	package t7015u "" u &&
	relabel u ab "site = [\"a\", \"b\"]" &&
	relabel u a "site = [\"a\"]" && relabel u b "site = [\"b\"]" &&
	T="oci://$REGISTRY/ns/t" && U="oci://$REGISTRY/ns/u" &&
	X="oci://$REGISTRY/ns/x" &&
	append u-ab "$T" t && append u-a "$U" u && append u-b "$U" u &&
	create "$X" --tree-id x --merge-from "$U#u" --merge-from "$T#t" \
		--keys-dir "$WORK/keys" &&
	merge_refused 1 "tree t at seq 1 and tree u at seq 1 both hold t7015u for a node both select" \
		"$X" --tree-id x
'

# v holds w on every node and again on those of site a, which l holds
# alike. Twelve labels more make 2 * 2^12 classes of nodes, past the 4,096
# the union decides on: it then compares operations, and those of l and v
# differ.
test_expect_success 'past 4,096 classes of nodes the union compares the operations' '
	keys="site = [\"a\"]" && i=0 &&
	while [ "$i" -lt 12 ]; do
		keys="$keys
k$i = [\"1\"]" && i=$((i + 1)) || return 1
	done &&
	relabel w k "$keys" &&
	L="oci://$REGISTRY/ns/l" && V="oci://$REGISTRY/ns/v" &&
	W="oci://$REGISTRY/ns/w" &&
	append w "$V" v && append w-a "$V" v &&
	create "$W" --tree-id w --merge-from "$V#v" --merge-from "$L#l" \
		--keys-dir "$WORK/keys" &&
	merge "$W" --tree-id w &&
	show "$W" w && copies w >"$WORK/copies" &&
	printf "%s\n" "1 add t7015w l:1" "2 delete t7015w l:2" \
		"3 add t7015w l:3" | cmp - "$WORK/copies" &&
	append w-k "$V" v &&
	merge_refused 1 "tree l at seq 1 and tree v at seq 1 both hold t7015w for a node both select" \
		"$W" --tree-id w
'

test_done
