#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7119 -- a subscription that names a tree service, without a service to
# answer: the sync fails under assignment_fetch and the node keeps its
# tree and what the tree loaded; a subscription that names a service and
# a reference, a repository and a service's authority, or an authority
# the config image does not hold is refused before the node asks anyone.
# After t7118, on the tree it left the node on. t9117 has a service answer.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
REGISTRY="$FIXTURES/tree-oci"
PINS=/run/shirudo/bpffs/upatches
WORK=$(mktemp -d)

for image in service-down service-reference service-outside oci-ca \
	migrate-a2; do
	[ -s "$SHIRUDO_TEST_KEY_FIXTURES/config-tree-$image.img" ] ||
		test_skip_all "missing config fixture: config-tree-$image"
done
[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(tree_state_field last_seq)" = 3 ] ||
	test_skip_all "tree state is not where t7118 leaves it"

cleanup()
{
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT
tree_registry_start "$REGISTRY" "$WORK"
cp "$TREE_STATE_FILE" "$WORK/state"

# What is loaded, by name.
loaded() {
	ls "$PINS" | sort
}
loaded >"$WORK/loaded"

# tree_sync, with what it says kept in $1.
tree_sync_err() {
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync 2>"$1" >/dev/null
}

# The node is as it was, and asked the registry nothing.
node_kept() {
	cmp -s "$TREE_STATE_FILE" "$WORK/state" &&
		loaded | cmp -s - "$WORK/loaded" &&
		[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ] &&
		! grep -q "/v2/" "$WORK/requests.log"
}

test_expect_success 'a tree service that does not answer leaves the node on its tree' '
	tree_configure service-down &&
	! tree_sync_err "$WORK/down.err" &&
	grep -q "phase=assignment_fetch rc=-" "$WORK/down.err" &&
	node_kept
'

test_expect_success 'a service names the reference itself' '
	tree_configure service-reference &&
	! tree_sync_err "$WORK/reference.err" &&
	grep -q "bpm tree sync: Invalid argument" "$WORK/reference.err" &&
	! grep -q "phase=assignment" "$WORK/reference.err" &&
	node_kept
'

test_expect_success 'the authority of a service is read from the config image' '
	tree_configure service-outside &&
	! tree_sync_err "$WORK/outside.err" &&
	grep -q "ca_file /etc/ssl/certs/ca-certificates.crt cannot be read from the config image" \
		"$WORK/outside.err" &&
	! grep -q "phase=assignment" "$WORK/outside.err" &&
	node_kept
'

test_expect_success 'a repository takes no authority of a service' '
	tree_configure oci-ca &&
	! tree_sync_err "$WORK/oci.err" &&
	grep -q "bpm tree sync: Invalid argument" "$WORK/oci.err" &&
	node_kept
'

test_expect_success 'and the node follows its tree again after them' '
	tree_configure migrate-a2 &&
	tree_sync "$WORK/after.json" &&
	[ "$(report_field last_seq <"$WORK/after.json")" = 3 ] &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state"
'

test_done
