#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9122 -- a node joins a tree, and leaves it for another, through the
# newest snapshot of the tree it joins. The operator appends five
# operations in segments of 2 to each of two trees, which leaves each
# with two sealed segments and two snapshots, at seq 2 and at seq 4, the
# second of which its newest segment names. An edge node that has
# followed no tree joins the first tree: it fetches that segment, the
# snapshot at seq 4 and the packages of the operations in effect there
# and of the one after, never the snapshot at seq 2 or a sealed segment,
# and measures and records those operations alone. A tree service then
# names the second tree, and the node leaves the first for it the same
# way, with what the first tree loaded unloaded and the leave measured
# in between.
#
# The service then names the first tree again, which accepts the nodes
# of the second from its fourth generation on. While the registry
# serves that generation at the tree's tag, from before the node left
# the tree at its fifth, the node stays on the second tree. With the
# tag back at the fifth it leaves the second tree and joins the first
# through the same snapshot, and applies the operation the operator
# appends after that.
#
# A registry that no longer serves the newest snapshot, or that serves
# the snapshot at seq 2 for its digest, stops the join with nothing
# recorded and nothing loaded, and stops the leave with the node on the
# first tree and what that tree loaded still loaded. So does a second
# tree that does not accept nodes of the first.
#
# end2end/host.sh runs it on the host after t9114, against a fifth fresh
# edge node, a registry that holds no tree and a tree service the test
# starts on the host.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
MOCK=$PWD/helper/tree-mock.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
# The tree the node's config names, and the one the tree service names.
FIRST=shirudo/pipeline-tree
FIRST_ID=first-tree
SECOND=shirudo/second-tree
SECOND_ID=second-tree
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
RUNTIME=/usr/local/bin/shirudo-runtime
BPM=/var/lib/shirudo/bpm
STATE=$BPM/upatch-tree
UNIT=shirudo-bpm-tree-sync
# Where the registry keeps a blob, a manifest included, by its digest.
BLOBS=/var/lib/registry/docker/registry/v2/blobs/sha256
# KEEPALIVE_WINDOW_OPS of the test VM bundle's target. The five
# operations of a tree fit in it, so the window of the node's keepalive
# starts at the snapshot it joined through.
WINDOW=7

[ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9114, on a fresh edge node"
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry CA in $E2E"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the tree service"
[ -s "$FIXTURES/config-assign.img" ] ||
	test_skip_all "the bundle holds no config-assign image"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
W=$(mktemp -d)

# Under the library's errexit a failing step would end the cleanup.
cleanup() {
	mock_stop || true
	rm -rf "$W"
}
trap cleanup EXIT

# Append the package $3, a path under $W/pkg without .bee, to the tree of
# ID $2 in the repository $1, in segments of 2 operations, with the
# options ${4...} of bpm tree append.
append() {
	repository=$1 id=$2 package=$3 &&
	shift 3 &&
	"$S" bpm tree append "$W/pkg/$package.bee" "oci://$REGISTRY/$repository" \
		--keys-dir "$KEYS" --tree-id "$id" --segment-ops 2 "$@" >&2
}

# Write the walk of the tree in the repository $1 back from its stable
# tag to the file $2.
walk() {
	"$S" bpm tree show "oci://$REGISTRY/$1" --cert "$KEYS/cert.der" --walk >"$2"
}

# The file the registry keeps the manifest of digest $1 in, 64 hex digits.
manifest_file() {
	printf '%s/%s/%s/data' "$BLOBS" "$(printf '%s' "$1" | cut -c 1-2)" "$1"
}

# Run the command line $1 in the registry's container.
registry_sh() {
	docker exec "$STACK_NAME-registry" sh -c "$1" </dev/null
}

# The registry no longer has the manifest of digest $1.
registry_loses() {
	file=$(manifest_file "$1") &&
	registry_sh "{ [ -e $file.kept ] || cp $file $file.kept; } && rm -f $file"
}

# The registry serves the manifest of digest $2 for the digest $1.
registry_serves() {
	file=$(manifest_file "$1") &&
	registry_sh "{ [ -e $file.kept ] || cp $file $file.kept; } &&
		cp $(manifest_file "$2") $file"
}

# The registry serves the manifest of digest $1 again.
registry_restores() {
	file=$(manifest_file "$1") &&
	registry_sh "cp $file.kept $file"
}

# The SHA-256 of what the registry answers a GET of the manifest of digest
# $2 in the repository $1 with.
manifest_served() {
	curl -fsS --cacert "$E2E/ca.pem" \
		-H "Accept: application/vnd.oci.image.manifest.v1+json" \
		"https://$REGISTRY/v2/$1/manifests/sha256:$2" | sha256sum |
		cut -d " " -f 1
}

# Sync the edge node in step $1 and write what it asked of the registry
# for the repository $2 to $W/requests, and the manifests it fetched
# there, each once, to $W/fetched.
sync_marked() {
	registry_mark "$1" &&
	unit_ok edge "$UNIT.service" &&
	registry_mark "$1-done" &&
	requests "$1" "$1-done" "$2" >"$W/requests" &&
	sed -n "s|^GET manifests/||p" "$W/requests" | sort -u >"$W/fetched"
}

# Start the sync of the edge node, which has to fail, and write what the
# unit logged in that run to $W/refused.
sync_refused() {
	on edge "journalctl -n 0 --show-cursor" |
		sed -n "s/^-- cursor: //p" >"$W/cursor" &&
	[ -s "$W/cursor" ] &&
	on edge "! systemctl start $UNIT.service" &&
	on edge "journalctl --sync &&
		journalctl -u $UNIT.service --no-pager \
			--after-cursor='$(cat "$W/cursor")'" >"$W/refused"
}

# What the edge node has loaded, one "<name> <payload>" a line.
loaded() {
	on edge "$RUNTIME upatch list --json" >"$W/upatches" &&
	python3 "$CHECKS" loaded "$W/upatches"
}

# Write the evidence of the edge node to $W/evidence.
attest() {
	on edge "$RUNTIME attest --nonce=$(openssl rand -hex 16)" >"$W/evidence"
}

# The edge node has no record of a tree, has loaded nothing and has
# measured no operation.
no_tree() {
	on edge "[ ! -e $STATE/state.json ] && [ ! -e $STATE/outcomes ] &&
		[ ! -e $STATE/tree-eventlog ] && [ ! -e $STATE/pending.json ]" &&
	test -z "$(loaded)" &&
	attest &&
	test -z "$(python3 "$CHECKS" tree-records "$W/evidence")"
}

# Copy the tree records of the edge node to $W/$1, $W/kept without one,
# to hold what a refused leave leaves against.
keep_records() {
	mkdir -p "$W/${1:-kept}" &&
	for file in state.json outcomes tree-eventlog; do
		on edge cat "$STATE/$file" >"$W/${1:-kept}/$file" || return 1
	done
}

# The registry serves the manifest of digest $2 at the tag stable of the
# repository $1, as a mirror that fell behind would.
tag_serves() {
	curl -fsS --cacert "$E2E/ca.pem" -o "$W/manifest" \
		-H "Accept: application/vnd.oci.image.manifest.v1+json" \
		"https://$REGISTRY/v2/$1/manifests/sha256:$2" &&
	curl -fsS --cacert "$E2E/ca.pem" -X PUT -o /dev/null \
		-H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
		--data-binary "@$W/manifest" \
		"https://$REGISTRY/v2/$1/manifests/stable"
}

# The manifest digest of the newest segment of the walk $1.
head_of() {
	python3 "$CHECKS" segments "$1" | cut -f 4 | sed -n "\$p"
}

# The edge node is on the second tree as keep_records found it, with
# what that tree left it with loaded, the leave of the first tree its
# one recorded leave, and nothing measured since.
stays_on_second() {
	for file in state.json outcomes tree-eventlog; do
		on edge cat "$STATE/$file" | cmp -s - "$W/kept-second/$file" || {
			echo "$file of the second tree changed" >&2
			return 1
		}
	done &&
	on edge "[ ! -e $BPM/tree-leaving.json ]" &&
	on edge cat "$BPM/tree-left.json" | cmp -s - "$W/tree-left.json" &&
	loaded | diff -u "$W/loaded-second" - >&2 &&
	attest &&
	python3 "$CHECKS" tree-records "$W/evidence" | diff -u "$W/records" - >&2
}

# The edge node is on the first tree as keep_records found it: its tree
# records are the same bytes, it has loaded what that tree left it with,
# and it has recorded and measured no leave.
stays() {
	for file in state.json outcomes tree-eventlog; do
		on edge cat "$STATE/$file" | cmp -s - "$W/kept/$file" || {
			echo "$file of the first tree changed" >&2
			return 1
		}
	done &&
	on edge "[ ! -e $BPM/tree-leaving.json ] && [ ! -e $BPM/tree-left.json ]" &&
	loaded | diff -u "$W/loaded-first" - >&2 &&
	attest &&
	python3 "$CHECKS" tree-records "$W/evidence" |
		diff -u "$W/records-first" - >&2
}

# Check the edge node at seq $2 of the walk $1, which it joined at seq
# $3: its records against the published operations and the snapshot's
# rule, its mask $4 and its loaded upatches, file $5.
node_check() {
	node_view edge &&
	test "$(view edge last_seq) $(view edge head_seq)" = "$2 $2" &&
	test "$(view edge join_seq) $(view edge segment_base_seq)" = "$3 $3" &&
	on edge "[ ! -e $STATE/pending.json ]" &&
	test "$(python3 "$CHECKS" expect "$W/view-edge" "$1" role=edge)" = "$4" &&
	test "$(view edge mask)" = "$4" &&
	loaded | diff -u "$5" - >&2
}

# The manifests a node that joins at the snapshot of digest $2 fetches
# from the tree of walk $1: the tag, the snapshot and the packages of
# the operations ${3...}, those in effect at the snapshot that select
# the node and those after it.
join_fetches() {
	walk=$1 snapshot=$2 &&
	shift 2 &&
	{
		echo stable &&
		echo "sha256:$snapshot" &&
		python3 "$CHECKS" artifacts "$walk" "$@" | sed "s/^/sha256:/"
	} | sort -u
}

# Neither the snapshot of digest $1 nor a sealed segment of the walk $2
# is among what the node asked the registry for, by digest or by tag.
no_older() {
	python3 "$CHECKS" segments "$2" | cut -f 4 | sed "\$d" >"$W/sealed" &&
	test "$(wc -l <"$W/sealed")" = 2 &&
	! grep -qF "$1" "$W/requests" &&
	! grep -qFf "$W/sealed" "$W/requests" &&
	! grep -q "segment-\|snapshot-" "$W/requests" || {
		sed "s/^/asked: /" "$W/requests" >&2
		return 1
	}
}

test_expect_success 'the edge node has followed no tree, and the registry holds none' '
	on edge "[ ! -e $BPM/tree-left.json ]" &&
	no_tree &&
	test "$(manifest_status "$FIRST/manifests/stable")" = 404 &&
	test "$(manifest_status "$SECOND/manifests/stable")" = 404
'

test_expect_success 'the node trusts the CA and reaches the registry' '
	node_reach edge
'

test_expect_success 'the operator builds xfs-fix 1.0.0 and 1.1.0, and net-guard 1.0.0' '
	packages_build 1.0.0/xfs-fix 1.1.0/xfs-fix 1.0.0/net-guard &&
	! cmp -s "$W/payload-xfs-fix-1.0.0" "$W/payload-xfs-fix-1.1.0"
'

# xfs-fix selects role=edge and net-guard every node. The snapshot at
# seq 2 holds both adds; the one at seq 4 holds net-guard and xfs-fix
# 1.1.0, as the delete at seq 3 took xfs-fix 1.0.0 from every node it
# reached.
test_expect_success 'five appends leave the first tree with two sealed segments and snapshots at seq 2 and 4' '
	append "$FIRST" "$FIRST_ID" 1.0.0/xfs-fix-1.0.0 &&
	append "$FIRST" "$FIRST_ID" 1.0.0/net-guard-1.0.0 &&
	append "$FIRST" "$FIRST_ID" 1.0.0/xfs-fix-1.0.0 --op delete &&
	append "$FIRST" "$FIRST_ID" 1.1.0/xfs-fix-1.1.0 \
		--accept-from "$SECOND_ID" &&
	walk "$FIRST" "$W/walk-first-4" &&
	python3 "$CHECKS" snapshot "$W/walk-first-4" >"$W/first-2" &&
	append "$FIRST" "$FIRST_ID" 1.0.0/net-guard-1.0.0 --op delete &&
	walk "$FIRST" "$W/walk-first" &&
	python3 "$CHECKS" snapshot "$W/walk-first" >"$W/first-4" &&
	printf "%s\t%s\t%s\n" 0 2 2 2 4 4 4 5 5 >"$W/bounds" &&
	python3 "$CHECKS" segments "$W/walk-first" | cut -f 1-3 |
		diff -u "$W/bounds" - >&2 &&
	! cmp -s "$W/first-2" "$W/first-4" &&
	for at in 2 4; do
		test "$(manifest_served "$FIRST" "$(cat "$W/first-$at")")" = \
			"$(cat "$W/first-$at")" || exit 1
	done
'

test_expect_success 'a join is refused while the registry does not serve the newest snapshot' '
	registry_loses "$(cat "$W/first-4")" &&
	test "$(manifest_status "$FIRST/manifests/sha256:$(cat "$W/first-4")")" = 404 &&
	sync_refused &&
	grep -q "bpm tree sync: snapshot_fetch failed: No such file or directory\$" "$W/refused" &&
	grep -q "bpm tree sync: the snapshot sha256:$(cat "$W/first-4") of tree $FIRST_ID at seq 4 cannot be fetched or is not the one its segment names\$" \
		"$W/refused" &&
	no_tree
'

test_expect_success 'a join is refused when the registry serves the snapshot at seq 2 for the newest' '
	registry_serves "$(cat "$W/first-4")" "$(cat "$W/first-2")" &&
	test "$(manifest_served "$FIRST" "$(cat "$W/first-4")")" = "$(cat "$W/first-2")" &&
	sync_refused &&
	grep -q "bpm tree sync: snapshot_fetch failed: Key was rejected by service\$" "$W/refused" &&
	no_tree
'

# The node applies net-guard and xfs-fix 1.1.0 from the snapshot, then
# the delete of net-guard at seq 5. It never had xfs-fix 1.0.0, which a
# join at seq 2 would have loaded and unloaded.
test_expect_success 'the node joins through the snapshot at seq 4 and fetches neither the one at seq 2 nor a sealed segment' '
	registry_restores "$(cat "$W/first-4")" &&
	test "$(manifest_served "$FIRST" "$(cat "$W/first-4")")" = "$(cat "$W/first-4")" &&
	sync_marked join "$FIRST" &&
	join_fetches "$W/walk-first" "$(cat "$W/first-4")" 2 4 5 |
		diff -u - "$W/fetched" >&2 &&
	no_older "$(cat "$W/first-2")" "$W/walk-first" &&
	printf "xfs-fix %s\n" "$(cat "$W/payload-xfs-fix-1.1.0")" >"$W/loaded-first" &&
	node_check "$W/walk-first" 5 4 QA== "$W/loaded-first" &&
	attest &&
	python3 "$CHECKS" tree-records "$W/evidence" >"$W/records-first" &&
	printf "op %s\n" 2 4 5 | diff -u - "$W/records-first" >&2
'

test_expect_success 'the keepalive of the node names the join, and its window starts there' '
	on edge "$RUNTIME status --keepalive" >"$W/keepalive" &&
	python3 - "$W/keepalive" "$W/view-edge" <<-\PY
	import json, sys
	body, view = (json.load(open(p)) for p in sys.argv[1:3])
	for key in "base_seq", "base_root", "mask", "last_seq", "projection_root":
	    assert body[key] == view[key], (key, body[key], view[key])
	assert body["join_seq"] == 4 and body["base_seq"] == 4, body
	PY
'

# The second tree has the same packages in another order: net-guard,
# xfs-fix 1.1.0, its delete and xfs-fix 1.0.0. Its segment after seq 2
# names a snapshot of both adds.
test_expect_success 'four appends leave the second tree with one sealed segment and a snapshot at seq 2' '
	append "$SECOND" "$SECOND_ID" 1.0.0/net-guard-1.0.0 &&
	append "$SECOND" "$SECOND_ID" 1.1.0/xfs-fix-1.1.0 &&
	append "$SECOND" "$SECOND_ID" 1.1.0/xfs-fix-1.1.0 --op delete &&
	append "$SECOND" "$SECOND_ID" 1.0.0/xfs-fix-1.0.0 &&
	walk "$SECOND" "$W/walk-second-4" &&
	python3 "$CHECKS" snapshot "$W/walk-second-4" >"$W/second-2" &&
	printf "%s\t%s\t%s\n" 0 2 2 2 4 4 >"$W/bounds" &&
	python3 "$CHECKS" segments "$W/walk-second-4" | cut -f 1-3 |
		diff -u "$W/bounds" - >&2
'

test_expect_success 'the node activates the config that names the tree service' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign" &&
	on edge "cat /run/shirudo/config/etc/shirudo/bpm/upatch-tree.conf" \
		>"$W/subscription" &&
	grep -qx "endpoint = shirudo://10.0.2.2:$PORT" "$W/subscription" &&
	keep_records
'

test_expect_success 'the service names the second tree, which does not accept the first, and the node stays' '
	mock_start assign "$SECOND_ID" "oci://$REGISTRY/$SECOND" &&
	sync_refused &&
	grep -q "bpm tree sync: leave_check failed: Operation not permitted\$" "$W/refused" &&
	grep -q "bpm tree sync: tree $SECOND_ID does not accept nodes from tree $FIRST_ID\$" \
		"$W/refused" &&
	stays
'

# The delete of net-guard seals the second segment: the snapshot at seq
# 4 holds net-guard and xfs-fix 1.0.0.
test_expect_success 'the fifth append accepts the nodes of the first tree and seals a second segment' '
	append "$SECOND" "$SECOND_ID" 1.0.0/net-guard-1.0.0 --op delete \
		--accept-from "$FIRST_ID" &&
	walk "$SECOND" "$W/walk-second" &&
	python3 "$CHECKS" snapshot "$W/walk-second" >"$W/second-4" &&
	printf "%s\t%s\t%s\n" 0 2 2 2 4 4 4 5 5 >"$W/bounds" &&
	python3 "$CHECKS" segments "$W/walk-second" | cut -f 1-3 |
		diff -u "$W/bounds" - >&2 &&
	! cmp -s "$W/second-2" "$W/second-4"
'

test_expect_success 'the leave is refused while the registry does not serve the newest snapshot of the second tree' '
	registry_loses "$(cat "$W/second-4")" &&
	test "$(manifest_status "$SECOND/manifests/sha256:$(cat "$W/second-4")")" = 404 &&
	sync_refused &&
	grep -q "bpm tree sync: leave_check failed: No such file or directory\$" "$W/refused" &&
	grep -q "bpm tree sync: the node follows tree $FIRST_ID and cannot join tree $SECOND_ID; it stays\$" \
		"$W/refused" &&
	stays
'

test_expect_success 'the leave is refused when the registry serves the snapshot at seq 2 for the newest' '
	registry_serves "$(cat "$W/second-4")" "$(cat "$W/second-2")" &&
	test "$(manifest_served "$SECOND" "$(cat "$W/second-4")")" = "$(cat "$W/second-2")" &&
	sync_refused &&
	grep -q "bpm tree sync: leave_check failed: Key was rejected by service\$" "$W/refused" &&
	grep -q "bpm tree sync: the snapshot sha256:$(cat "$W/second-4") of tree $SECOND_ID at seq 4 cannot be fetched or is not the one its segment names\$" \
		"$W/refused" &&
	stays
'

# The join applies net-guard and xfs-fix 1.0.0 from the snapshot, then
# the delete of net-guard at seq 5.
test_expect_success 'the node leaves the first tree and joins the second through its snapshot at seq 4' '
	registry_restores "$(cat "$W/second-4")" &&
	sync_marked change "$SECOND" &&
	join_fetches "$W/walk-second" "$(cat "$W/second-4")" 1 4 5 |
		diff -u - "$W/fetched" >&2 &&
	no_older "$(cat "$W/second-2")" "$W/walk-second" &&
	printf "xfs-fix %s\n" "$(cat "$W/payload-xfs-fix-1.0.0")" >"$W/loaded-second" &&
	node_check "$W/walk-second" 5 4 QA== "$W/loaded-second" &&
	test "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"tree_id\"])" "$W/state.json-edge")" = "$SECOND_ID"
'

test_expect_success 'the node measured the join, the unload, the leave and the second join, and recorded the leave' '
	attest &&
	{
		cat "$W/records-first" &&
		printf "unload xfs-fix %s\n" "$(cat "$W/payload-xfs-fix-1.1.0")" &&
		printf "leave %s 5 %s\n" "$FIRST_ID" "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"projection_root\"])" "$W/kept/state.json")" &&
		printf "op %s\n" 1 4 5
	} >"$W/records" &&
	python3 "$CHECKS" tree-records "$W/evidence" | diff -u "$W/records" - >&2 &&
	on edge "[ ! -e $BPM/tree-leaving.json ]" &&
	on edge cat "$BPM/tree-left.json" >"$W/tree-left.json" &&
	python3 - "$W/tree-left.json" "$FIRST_ID" <<-\PY
	import json, sys
	left = json.load(open(sys.argv[1]))["trees"]
	assert [(t["tree_id"], t["generation"], t["last_seq"]) for t in left] == [
	    (sys.argv[2], 5, 5)], left
	PY
'

# The fourth generation of the first tree accepts the nodes of the
# second, so the one thing against it is the generation the node left
# the first tree at.
test_expect_success 'the service names the first tree at a publication from before the node left it, and the node stays' '
	test "$(cat "$W/mock/log")" = "$(printf "POST /v1/tree: 200\n%.0s" 1 2 3 4)" &&
	keep_records kept-second &&
	tag_serves "$FIRST" "$(head_of "$W/walk-first-4")" &&
	mock_start assign "$FIRST_ID" "oci://$REGISTRY/$FIRST" &&
	sync_refused &&
	grep -q "leave_check failed: Numerical result out of range" "$W/refused" &&
	grep -q "bpm tree sync: the node follows tree $SECOND_ID and cannot join tree $FIRST_ID; it stays\$" \
		"$W/refused" &&
	stays_on_second
'

test_expect_success 'at the publication it left the first tree at, the node leaves the second and joins the first through its snapshot' '
	tag_serves "$FIRST" "$(head_of "$W/walk-first")" &&
	unit_ok edge "$UNIT.service" &&
	node_check "$W/walk-first" 5 4 QA== "$W/loaded-first" &&
	test "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"tree_id\"])" "$W/state.json-edge")" = "$FIRST_ID" &&
	attest &&
	{
		cat "$W/records" &&
		printf "unload xfs-fix %s\n" "$(cat "$W/payload-xfs-fix-1.0.0")" &&
		printf "leave %s 5 %s\n" "$SECOND_ID" "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"projection_root\"])" "$W/kept-second/state.json")" &&
		printf "op %s\n" 2 4 5
	} >"$W/records-back" &&
	python3 "$CHECKS" tree-records "$W/evidence" |
		diff -u "$W/records-back" - >&2 &&
	on edge "[ ! -e $BPM/tree-leaving.json ]" &&
	on edge cat "$BPM/tree-left.json" >"$W/tree-left-back.json" &&
	python3 - "$W/tree-left-back.json" "$FIRST_ID" "$SECOND_ID" <<-\PY
	import json, sys
	left = json.load(open(sys.argv[1]))["trees"]
	assert sorted((t["tree_id"], t["generation"], t["last_seq"])
	              for t in left) == [(sys.argv[2], 5, 5),
	                                 (sys.argv[3], 5, 5)], left
	PY
'

# The delete of xfs-fix 1.1.0 stays in the segment the node is in, so
# the node goes on from where it joined.
test_expect_success 'the node applies the operation the operator appends to the first tree after that' '
	append "$FIRST" "$FIRST_ID" 1.1.0/xfs-fix-1.1.0 --op delete &&
	walk "$FIRST" "$W/walk-first-6" &&
	unit_ok edge "$UNIT.service" &&
	node_view edge &&
	test "$(view edge last_seq) $(view edge head_seq)" = "6 6" &&
	test "$(view edge join_seq) $(view edge segment_base_seq)" = "4 4" &&
	test "$(view edge mask)" = \
		"$(python3 "$CHECKS" expect "$W/view-edge" "$W/walk-first-6" role=edge)" &&
	test -z "$(loaded)" &&
	attest &&
	{ cat "$W/records-back" && echo "op 6"; } >"$W/records-head" &&
	python3 "$CHECKS" tree-records "$W/evidence" |
		diff -u "$W/records-head" - >&2 &&
	on edge "$RUNTIME status --keepalive" >"$W/keepalive" &&
	python3 - "$W/keepalive" "$FIRST_ID" <<-\PY
	import json, sys
	body = json.load(open(sys.argv[1]))
	assert body["tree_id"] == sys.argv[2], body
	assert (body["join_seq"], body["last_seq"]) == (4, 6), body
	PY
'

test_expect_success 'the service was asked at each sync, and the evidence verifies against the names of the vTPM builder' '
	test "$(cat "$W/mock/log")" = "$(printf "POST /v1/tree: 200\n%.0s" 1 2 3)" &&
	nonce=$(openssl rand -hex 16) &&
	on edge "$RUNTIME attest --nonce=$nonce" >"$W/evidence" &&
	"$S" attest verify --evidence="$W/evidence" --nonce="$nonce" \
		--ak-name="$(node_builder_name edge ak)" \
		--ek-name="$(node_builder_name edge ek)" --require-p384-ek \
		--allow-runtime-events --require-initrd >"$W/verify.out" 2>&1 &&
	grep -qx "Verdict: *OK" "$W/verify.out" || {
		cat "$W/verify.out" >&2
		false
	}
'

test_done
