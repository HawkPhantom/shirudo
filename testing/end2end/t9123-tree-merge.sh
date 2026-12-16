#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9123 -- two nodes follow a merged tree whose sources hold one upatch
# name with two payloads. The tree site-edge holds xfs-fix 1.0.0 for
# role=edge and the tree site-core xfs-fix 1.1.0 for role=core, and no
# node has both labels: bpm tree merge takes both adds, the edge node
# loads 1.0.0 and node B (role=core) 1.1.0, and each passes over the
# other's. site-edge then holds xfs-fix 1.2.0 for every node, which
# node B is one of: the merge is refused, the merged tree stays as it
# was and so do the nodes. With xfs-fix 1.3.0 for role=edge in its
# place the merge deletes both adds it held of the name and takes both
# sources' again, so the edge node goes from 1.0.0 to 1.3.0 and node B
# unloads 1.1.0 and loads it again.
#
# end2end/host.sh runs it on the host after t9122, against a third
# fresh edge node and node B and a registry that holds no tree.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
# The tree the nodes' config names, and its two sources.
MERGED=shirudo/pipeline-tree
MERGED_ID=merged
EDGE=shirudo/site-edge
EDGE_ID=site-edge
CORE=shirudo/site-core
CORE_ID=site-core
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
UNIT=shirudo-bpm-tree-sync

[ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9122, on a fresh edge node and node B"
KEYS=$END2END_KEYS
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry CA in $E2E"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
node_wait b 0 || test_skip_all "the fresh node B is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Build xfs-fix $1 under $W/pkg/$1 for the nodes of role $2, or for
# every node without one, and write its payload_sha256 to $W/payload-$1.
# The program is named for the version, so that no two payloads are the
# same.
build() {
	dir=$W/pkg/$1/xfs-fix &&
	mkdir -p "$W/pkg/$1" &&
	cp -R "$FIX/xfs-fix" "$dir" &&
	ln -s "$REPO/vendor" "$dir/vendor" &&
	ln -s "$REPO/bpf" "$dir/bpf" &&
	sed -i "s/BPF_PROG(xfs_fix)/BPF_PROG(xfs_fix_$(echo "$1" | tr . _))/" \
		"$dir/xfs-fix.bpf.c" &&
	if [ -n "$2" ]; then
		sed -i "s/^role = .*/role = [\"$2\"]/" "$dir/Beefile"
	else
		sed -i "/^\[upatches\.tree\.selector\.labels\]/,\$d" "$dir/Beefile"
	fi &&
	(cd "$W/pkg/$1" && "$S" bpm build xfs-fix --version "$1" \
		--keys-dir "$KEYS") >&2 &&
	payload "$1" xfs-fix >"$W/payload-$1"
}

# Append xfs-fix $3 to the tree of ID $2 in the repository $1, with the
# options ${4...} of bpm tree append.
append() {
	repository=$1 id=$2 version=$3 &&
	shift 3 &&
	"$S" bpm tree append "$W/pkg/$version/xfs-fix-$version.bee" \
		"oci://$REGISTRY/$repository" --keys-dir "$KEYS" \
		--tree-id "$id" "$@" >&2
}

# Bring the merged tree to what its sources hold.
merge() {
	"$S" bpm tree merge "oci://$REGISTRY/$MERGED" --tree-id "$MERGED_ID" \
		--keys-dir "$KEYS" >"$W/merge.out" 2>"$W/merge.err"
}

# Write the operations of the merged tree to $W/operations, one "<seq>
# <op> <payload> <role the selector names, - for none> <source tree>" a
# line. A delete has - for its payload, as its artifact is the unload
# directive, and - for its source when the merge made it.
operations() {
	"$S" bpm tree show "oci://$REGISTRY/$MERGED" --cert "$KEYS/cert.der" \
		--walk >"$W/walk" &&
	python3 - "$W/walk" >"$W/operations" <<-\PY
	import json, sys
	text = open(sys.argv[1], encoding="utf-8").read()
	decoder, at = json.JSONDecoder(), 0
	while text[at:].strip():
	    segment, at = decoder.raw_decode(text, at + len(text[at:]) -
	                                     len(text[at:].lstrip()))
	    for op in segment["document"]["operations"]:
	        role = op.get("selector", {}).get("labels", {}).get("role", ["-"])
	        payload = op["artifact"]["payload_sha256"].removeprefix("sha256:")
	        print(op["seq"], op["op"],
	              payload if op["op"] == "add" else "-",
	              ",".join(role), op.get("from", {}).get("tree_id", "-"))
	PY
}

# What node $1 has loaded, one "<name> <payload>" a line.
loaded() {
	on "$1" "$RUNTIME upatch list --json" >"$W/upatches-$1" &&
	python3 "$CHECKS" loaded "$W/upatches-$1"
}

# The seq of every tree operation node $1 measured, on one line.
measured() {
	on "$1" "$RUNTIME attest --nonce=$(openssl rand -hex 16)" \
		>"$W/evidence-$1" &&
	python3 "$CHECKS" tree-events "$W/evidence-$1"
}

# Sync node $1 of role $2 and check it at seq $3 of the merged tree with
# xfs-fix $4 loaded and the operations $5 measured: its outcomes are
# those of a node of that role.
synced() {
	unit_ok "$1" "$UNIT.service" &&
	node_view "$1" &&
	test "$(view "$1" last_seq) $(view "$1" head_seq)" = "$3 $3" &&
	test "$(view "$1" join_seq)" = 0 &&
	python3 "$CHECKS" expect "$W/view-$1" "$W/walk" "role=$2" >/dev/null &&
	test "$(loaded "$1")" = "xfs-fix $(cat "$W/payload-$4")" &&
	test "$(measured "$1")" = "$5"
}

test_expect_success 'the nodes have followed no tree, and the registry holds none' '
	for node in edge b; do
		on "$node" "[ ! -e $STATE/state.json ]" &&
		test -z "$(loaded "$node")" || exit 1
	done &&
	for repository in "$MERGED" "$EDGE" "$CORE"; do
		test "$(manifest_status "$repository/manifests/stable")" = 404 ||
			exit 1
	done
'

test_expect_success 'the nodes trust the CA and reach the registry' '
	node_reach edge &&
	node_reach b
'

test_expect_success 'the operator builds four versions of xfs-fix, each of another payload' '
	build 1.0.0 edge &&
	build 1.1.0 core &&
	build 1.2.0 "" &&
	build 1.3.0 edge &&
	test "$(cat "$W"/payload-1.?.0 | sort -u | wc -l)" = 4
'

# site-core has the lower tree ID, so its add comes first.
test_expect_success 'the merge takes both payloads of xfs-fix, as no node is selected by both' '
	append "$EDGE" "$EDGE_ID" 1.0.0 &&
	append "$CORE" "$CORE_ID" 1.1.0 &&
	"$S" bpm tree create "oci://$REGISTRY/$MERGED" --tree-id "$MERGED_ID" \
		--merge-from "oci://$REGISTRY/$EDGE#$EDGE_ID" \
		--merge-from "oci://$REGISTRY/$CORE#$CORE_ID" \
		--keys-dir "$KEYS" >&2 &&
	merge &&
	operations &&
	cat >"$W/expected" <<-EOF &&
	1 add $(cat "$W/payload-1.1.0") core $CORE_ID
	2 add $(cat "$W/payload-1.0.0") edge $EDGE_ID
	EOF
	diff -u "$W/expected" "$W/operations" >&2
'

test_expect_success 'the edge node loads 1.0.0 and node B 1.1.0, each passing over the other add' '
	synced edge edge 2 1.0.0 2 &&
	synced b core 2 1.1.0 1
'

test_expect_success 'a merge is refused while a source holds xfs-fix for a node the other selects' '
	append "$EDGE" "$EDGE_ID" 1.0.0 --op delete &&
	append "$EDGE" "$EDGE_ID" 1.2.0 &&
	cp "$W/walk" "$W/walk-before" &&
	! merge &&
	grep -q "both hold xfs-fix for a node both select, and not the same operations of it; nothing is published\$" \
		"$W/merge.err" &&
	operations &&
	cmp -s "$W/walk-before" "$W/walk" &&
	synced edge edge 2 1.0.0 2 &&
	synced b core 2 1.1.0 1
'

# The merge compares what it holds of a name with what its sources hold
# of it as a whole: one add of xfs-fix differs, so it deletes both, the
# newer first, and takes both again.
test_expect_success 'with 1.3.0 for role=edge in its place the merge deletes what it held of xfs-fix and takes both sources again' '
	append "$EDGE" "$EDGE_ID" 1.2.0 --op delete &&
	append "$EDGE" "$EDGE_ID" 1.3.0 &&
	merge &&
	operations &&
	cat >>"$W/expected" <<-EOF &&
	3 delete - edge -
	4 delete - core -
	5 add $(cat "$W/payload-1.1.0") core $CORE_ID
	6 add $(cat "$W/payload-1.3.0") edge $EDGE_ID
	EOF
	diff -u "$W/expected" "$W/operations" >&2
'

test_expect_success 'the edge node goes from 1.0.0 to 1.3.0, and node B loads 1.1.0 again' '
	synced edge edge 6 1.3.0 "2 3 6" &&
	synced b core 6 1.1.0 "1 4 5"
'

test_expect_success 'a merge with nothing new publishes nothing' '
	cp "$W/walk" "$W/walk-before" &&
	merge &&
	operations &&
	cmp -s "$W/walk-before" "$W/walk"
'

test_done
