#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9121 -- a node whose tree service does not answer stays on its tree and
# asks again. The edge node holds the tree of t9111 with xfs-fix loaded.
# It activates config-assign, whose subscription names a tree service,
# helper/tree-mock.py on the host, and the service assigns it the tree it
# follows. The operator appends net-guard, and the service then keeps the
# node's next query without an answer: the sync that
# shirudo-bpm-tree-sync.timer starts gives the query up after 30 seconds
# and fails under assignment_fetch, with the node at the operation it had
# applied and xfs-fix loaded. Nobody starts the sync again. The timer
# does, a minute after the run that failed, the service answers, and the
# node applies the tree to its head and loads net-guard.
#
# end2end/host.sh runs it on the host after t9111, against the edge node
# of the second pair and the tree that test leaves in the registry.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
MOCK=$PWD/helper/tree-mock.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
TREE=oci://$REGISTRY/shirudo/pipeline-tree
TREE_ID=segments
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
PINS=/run/shirudo/bpffs/upatches
UNIT=shirudo-bpm-tree-sync

[ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9111, on the nodes of that test"
KEYS=$END2END_KEYS
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry CA in $E2E"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the tree service"
[ -s "$FIXTURES/config-assign.img" ] ||
	test_skip_all "the bundle holds no config-assign image"
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the edge node of the second pair is not up"
W=$(mktemp -d)

mock_stop() {
	[ -s "$W/mock.pid" ] || return 0
	pid=$(cat "$W/mock.pid")
	rm -f "$W/mock.pid"
	kill "$pid" 2>/dev/null || return 0
	i=0
	while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	! kill -0 "$pid" 2>/dev/null
}

# Under the library's errexit a failing step would end the cleanup.
cleanup() {
	on edge "systemctl stop $UNIT.timer" >/dev/null 2>&1 || true
	mock_stop || true
	rm -rf "$W"
}
trap cleanup EXIT

# Start the tree service in the mode $1 on the host, which the nodes
# reach as 10.0.2.2, with an empty log. It assigns the tree of t9111.
mock_start() {
	mock_stop &&
	rm -rf "$W/mock" "$W/mock.port" &&
	mkdir "$W/mock" &&
	{
		python3 "$MOCK" "$1" "$PORT" "$W/mock.port" "$W/mock" \
			"$TREE_ID" "$TREE" stable "$FIXTURES/enroll-server.pem" \
			"$FIXTURES/enroll-server.key" >"$W/mock.out" 2>&1 &
		echo $! >"$W/mock.pid"
	} &&
	i=0 &&
	while [ ! -s "$W/mock.port" ] && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done &&
	[ -s "$W/mock.port" ] || {
		cat "$W/mock.out" >&2
		return 1
	}
}

# Wait up to $2 seconds for the service's log to be the lines $1.
mock_wait() {
	i=0
	until [ -e "$W/mock/log" ] && [ "$(cat "$W/mock/log")" = "$1" ]; do
		i=$((i + 1))
		[ "$i" -lt "$2" ] || {
			[ ! -e "$W/mock/log" ] || sed "s/^/service: /" "$W/mock/log" >&2
			return 1
		}
		sleep 1
	done
}

# The key $1 of the edge node's tree state.
state() {
	on edge cat "$STATE/state.json" |
		python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

# The upatches the edge node holds pins of, on one line. It asks no
# shirudo command, which would wait for the lock a sync holds.
pinned() {
	on edge "ls $PINS" | tr '\n' ' '
}

# Wait up to $2 seconds for the sync unit of the edge node to be $1,
# failed or inactive.
unit_wait() {
	on edge "i=0
		until [ \"\$(systemctl show -p ActiveState --value $UNIT.service)\" = $1 ]; do
			i=\$((i + 1))
			[ \$i -lt $2 ] || {
				journalctl -u $UNIT.service --no-pager | tail -n 20 >&2
				exit 1
			}
			sleep 1
		done"
}

# Wait up to $2 seconds for the edge node to have applied seq $1.
seq_wait() {
	i=0
	until [ "$(state last_seq 2>/dev/null)" = "$1" ]; do
		i=$((i + 1))
		[ "$i" -lt "$2" ] || return 1
		sleep 1
	done
}

# The sync unit's journal of the edge node since the time in $W/start,
# each line after the time systemd took it at.
journal() {
	on edge "journalctl -u $UNIT.service --no-pager -o short-unix \
		--since @$(cat "$W/start")"
}

# The seconds from the start of the first run of the sync unit in the
# journal $1 to the start of its second and last one.
runs_apart() {
	awk '/ Starting / { at[n++] = $1 }
		END { if (n == 2) printf "%d\n", at[1] - at[0] }' "$1"
}

test_expect_success 'the edge node holds the tree of t9111 at seq 5, with xfs-fix loaded' '
	test "$(state tree_id)" = "$TREE_ID" &&
	test "$(state last_seq) $(state head_seq)" = "5 5" &&
	test "$(pinned)" = "xfs-fix " &&
	on edge "! systemctl is-active -q $UNIT.timer"
'

test_expect_success 'the node activates the config that names the tree service' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign" &&
	on edge "cat /run/shirudo/config/etc/shirudo/bpm/upatch-tree.conf" \
		>"$W/subscription" &&
	grep -qx "endpoint = shirudo://10.0.2.2:$PORT" "$W/subscription" &&
	! grep -q "^reference" "$W/subscription"
'

# The name comes from the builder of the node's vTPM, never from the node.
test_expect_success 'the service assigns the node the tree it follows, and the sync changes nothing' '
	mock_start assign &&
	unit_ok edge "$UNIT.service" &&
	test "$(cat "$W/mock/log")" = "POST /v1/tree: 200" &&
	test "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"ak_name\"])" "$W/mock/1-query.json")" = \
		"$(node_builder_name edge ak)" &&
	test "$(state tree_id)" = "$TREE_ID" &&
	test "$(state last_seq) $(state head_seq)" = "5 5" &&
	test "$(pinned)" = "xfs-fix "
'

test_expect_success 'the operator appends net-guard, which every node takes, as seq 6' '
	mkdir "$W/pkg" &&
	cp -R "$FIX/net-guard" "$W/pkg/net-guard" &&
	ln -s "$REPO/vendor" "$W/pkg/net-guard/vendor" &&
	ln -s "$REPO/bpf" "$W/pkg/net-guard/bpf" &&
	(cd "$W/pkg" && "$S" bpm build net-guard --version 1.0.0 \
		--keys-dir "$KEYS") >&2 &&
	"$S" bpm tree append "$W/pkg/net-guard-1.0.0.bee" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" --segment-ops 2 >&2 &&
	"$S" bpm tree show "$TREE" --cert "$KEYS/cert.der" --walk >"$W/walk" &&
	test "$(python3 "$CHECKS" operations "$W/walk" | wc -l)" = 6
'

# The timer has not run since the node booted, more than OnBootSec ago,
# so it starts the sync as it starts itself.
test_expect_success 'the service leaves the next query without an answer, and the sync the timer starts fails' '
	mock_start silent &&
	on edge "date +%s" >"$W/start" &&
	on edge "systemctl start $UNIT.timer" &&
	mock_wait "POST /v1/tree: no answer" 30 &&
	unit_wait failed 60 &&
	journal >"$W/failed.log" &&
	grep -q "bpm tree sync: assignment_fetch failed: Connection timed out" "$W/failed.log"
'

test_expect_success 'the node stays on its tree at seq 5 and keeps xfs-fix loaded' '
	test "$(state tree_id)" = "$TREE_ID" &&
	test "$(state last_seq)" = 5 &&
	test "$(pinned)" = "xfs-fix " &&
	on edge "systemctl is-active -q $UNIT.timer"
'

# Nothing here starts the unit: the second query is the timer's, which
# counts OnUnitActiveSec, a minute, from the start of the run that failed.
test_expect_success 'the timer starts the sync again a minute after, the service answers and the node applies seq 6' '
	mock_wait "POST /v1/tree: no answer
POST /v1/tree: 200" 120 &&
	seq_wait 6 60 &&
	unit_wait inactive 60 &&
	on edge "systemctl stop $UNIT.timer" &&
	test "$(on edge "systemctl show -p Result --value $UNIT.service")" = success &&
	test "$(state last_seq) $(state head_seq)" = "6 6" &&
	test "$(pinned)" = "net-guard xfs-fix " &&
	journal >"$W/retried.log" &&
	test "$(grep -c "bpm tree sync: assignment_fetch failed" "$W/retried.log")" = 1 &&
	apart=$(runs_apart "$W/retried.log") &&
	test "$apart" -ge 55 &&
	test "$apart" -le 90
'

test_expect_success 'the node measured the operation, and its state names the tree and where it synced it' '
	on edge "$RUNTIME attest --nonce=$(openssl rand -hex 16)" >"$W/evidence" &&
	test "$(python3 "$CHECKS" tree-events "$W/evidence")" = "1 2 3 4 5 6" &&
	test "$(state endpoint)" = "$TREE" &&
	test "$(state reference)" = stable
'

test_done
