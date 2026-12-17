#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9124 -- two nodes follow a merged tree while its sources change. The
# tree site-edge holds net-guard for every node and the tree site-core
# xfs-fix 1.1.0 for role=core. bpm tree create makes the merged tree with
# no operation, and its first merge takes both adds: the edge node loads
# net-guard and node B (role=core) net-guard and xfs-fix 1.1.0. Then
# site-edge deletes net-guard and adds xfs-fix 1.0.0 for role=edge, and
# site-core adds net-audit for role=core. The second merge deletes
# net-guard, which neither source holds now, takes net-audit, and takes
# only the add of xfs-fix that extends what it holds of the name, so node
# B keeps xfs-fix 1.1.0 loaded while the edge node loads 1.0.0.
#
# end2end/host.sh runs it on the host after t9123, against a fourth fresh
# pair of an edge node and node B and a registry that holds no tree.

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
	test_skip_all "end2end/host.sh runs it after t9123, on a fresh edge node and node B"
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

# Build the upatch $1 at version $2 under $W/pkg/$2 from the pipeline
# fixture $4, for the nodes of role $3 or for every node without one, and
# write its payload_sha256 to $W/payload-$1-$2. A upatch of another name
# than its fixture takes the name in the Beefile and the source file. The
# program is named for the upatch and its version, so that no two
# payloads are the same.
build() {
	dir=$W/pkg/$2/$1 &&
	mkdir -p "$W/pkg/$2" &&
	cp -R "$FIX/$4" "$dir" &&
	ln -s "$REPO/vendor" "$dir/vendor" &&
	ln -s "$REPO/bpf" "$dir/bpf" &&
	if [ "$1" != "$4" ]; then
		mv "$dir/$4.bpf.c" "$dir/$1.bpf.c" &&
		sed -i "s/$4/$1/g" "$dir/Beefile"
	fi &&
	sed -i "s/BPF_PROG([a-z_]*)/BPF_PROG($(echo "$1_$2" | tr .- __))/" \
		"$dir/$1.bpf.c" &&
	sed -i "/^\[upatches\.tree\.selector\.labels\]/,\$d" "$dir/Beefile" &&
	if [ -n "$3" ]; then
		printf '\n[upatches.tree.selector.labels]\nrole = ["%s"]\n' \
			"$3" >>"$dir/Beefile"
	fi &&
	(cd "$W/pkg/$2" && "$S" bpm build "$1" --version "$2" \
		--keys-dir "$KEYS") >&2 &&
	payload "$2" "$1" >"$W/payload-$1-$2"
}

# Append the upatch $3 at version $4 to the tree of ID $2 in the
# repository $1, with the options ${5...} of bpm tree append.
append() {
	repository=$1 id=$2 upatch=$3 version=$4 &&
	shift 4 &&
	"$S" bpm tree append "$W/pkg/$version/$upatch-$version.bee" \
		"oci://$REGISTRY/$repository" --keys-dir "$KEYS" \
		--tree-id "$id" "$@" >&2
}

# Bring the merged tree to what its sources hold.
merge() {
	"$S" bpm tree merge "oci://$REGISTRY/$MERGED" --tree-id "$MERGED_ID" \
		--keys-dir "$KEYS" >"$W/merge.out" 2>"$W/merge.err"
}

# Write the operations of the merged tree to $W/operations, one "<seq>
# <op> <upatch> <payload> <role the selector names, - for none> <source
# tree> <seq in the source>" a line. A delete has - for its payload, as
# its artifact is the unload directive, and - for its source and seq when
# the merge made it.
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
	        source = op.get("from", {})
	        print(op["seq"], op["op"], op["id"],
	              payload if op["op"] == "add" else "-", ",".join(role),
	              source.get("tree_id", "-"), source.get("seq", "-"))
	PY
}

# What node $1 has loaded, one "<name> <payload>" a line, by name.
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
# the operations $4 measured and the upatches ${5...} loaded, each
# <upatch>-<version>: its outcomes are those of a node of that role.
synced() {
	node=$1 role=$2 seq=$3 events=$4 &&
	shift 4 &&
	for upatch in "$@"; do
		echo "${upatch%-*} $(cat "$W/payload-$upatch")"
	done | LC_ALL=C sort >"$W/loaded-expected-$node" &&
	unit_ok "$node" "$UNIT.service" &&
	node_view "$node" &&
	test "$(view "$node" last_seq) $(view "$node" head_seq)" = "$seq $seq" &&
	test "$(view "$node" join_seq)" = 0 &&
	python3 "$CHECKS" expect "$W/view-$node" "$W/walk" "role=$role" \
		>/dev/null &&
	loaded "$node" >"$W/loaded-$node" &&
	diff -u "$W/loaded-expected-$node" "$W/loaded-$node" >&2 &&
	test "$(measured "$node")" = "$events"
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

test_expect_success 'the operator builds net-guard, xfs-fix for each role and net-audit' '
	build net-guard 1.0.0 "" net-guard &&
	build xfs-fix 1.1.0 core xfs-fix &&
	build xfs-fix 1.0.0 edge xfs-fix &&
	build net-audit 1.0.0 core net-guard &&
	test "$(cat "$W"/payload-* | sort -u | wc -l)" = 4
'

test_expect_success 'a merged tree holds no operation until its first merge' '
	append "$EDGE" "$EDGE_ID" net-guard 1.0.0 &&
	append "$CORE" "$CORE_ID" xfs-fix 1.1.0 &&
	"$S" bpm tree create "oci://$REGISTRY/$MERGED" --tree-id "$MERGED_ID" \
		--merge-from "oci://$REGISTRY/$EDGE#$EDGE_ID" \
		--merge-from "oci://$REGISTRY/$CORE#$CORE_ID" \
		--keys-dir "$KEYS" >&2 &&
	operations &&
	test ! -s "$W/operations"
'

test_expect_success 'the first merge takes net-guard of site-edge and xfs-fix 1.1.0 of site-core' '
	merge &&
	operations &&
	cat >"$W/expected" <<-EOF &&
	1 add net-guard $(cat "$W/payload-net-guard-1.0.0") - $EDGE_ID 1
	2 add xfs-fix $(cat "$W/payload-xfs-fix-1.1.0") core $CORE_ID 1
	EOF
	diff -u "$W/expected" "$W/operations" >&2
'

test_expect_success 'the edge node loads net-guard, and node B net-guard and xfs-fix 1.1.0' '
	synced edge edge 2 1 net-guard-1.0.0 &&
	synced b core 2 "1 2" net-guard-1.0.0 xfs-fix-1.1.0
'

# Every delete the merge makes comes before its copies. What it holds of
# xfs-fix is the start of what its sources hold of it now, so it takes
# the rest alone.
test_expect_success 'after the sources change, the merge deletes net-guard and takes net-audit and the rest of xfs-fix' '
	append "$EDGE" "$EDGE_ID" net-guard 1.0.0 --op delete &&
	append "$EDGE" "$EDGE_ID" xfs-fix 1.0.0 &&
	append "$CORE" "$CORE_ID" net-audit 1.0.0 &&
	merge &&
	operations &&
	cat >>"$W/expected" <<-EOF &&
	3 delete net-guard - - - -
	4 add net-audit $(cat "$W/payload-net-audit-1.0.0") core $CORE_ID 2
	5 add xfs-fix $(cat "$W/payload-xfs-fix-1.0.0") edge $EDGE_ID 3
	EOF
	diff -u "$W/expected" "$W/operations" >&2
'

test_expect_success 'the edge node trades net-guard for xfs-fix 1.0.0, and node B net-guard for net-audit' '
	synced edge edge 5 "1 3 5" xfs-fix-1.0.0 &&
	synced b core 5 "1 2 3 4" net-audit-1.0.0 xfs-fix-1.1.0
'

test_expect_success 'a merge with nothing new publishes nothing' '
	cp "$W/walk" "$W/walk-before" &&
	merge &&
	operations &&
	cmp -s "$W/walk-before" "$W/walk"
'

test_done
