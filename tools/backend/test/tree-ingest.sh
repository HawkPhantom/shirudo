#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The stored `bpm tree show` output for the generation 3 publication of
# shirudo's testing/fixtures/keepalive/tree-1.1.0.json loads once: a
# second run inserts nothing and leaves published_at alone, and a run
# after one that stopped before its last insert completes it. The same
# tree loads again for tenant acme, and for tenant globex a publication
# of the same tree_id and generation under another manifest: each tenant
# has a tree of its own.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/tree-ingest
show=$test/tree-show-1.1.0.json

query()
{
	# shellcheck disable=SC2086 # a command with its options, to be split
	$CLICKHOUSE_CLIENT --query "$1"
}

rows()
{
	query "SELECT (SELECT count() FROM shirudo.tree_pubs),
		      (SELECT count() FROM shirudo.tree_ops),
		      (SELECT count() FROM shirudo.upatch_fixes)"
}

"$job" --input "$show"
echo 'rows inserted, before any merge:'
rows
first=$(query 'SELECT published_at FROM shirudo.tree_pubs FINAL')

sleep 0.1
"$job" --input - <"$show"
rows
[ "$(query 'SELECT published_at FROM shirudo.tree_pubs FINAL')" = "$first" ]
echo 'published_at kept'

query 'TRUNCATE TABLE shirudo.tree_pubs'
"$job" --input "$show"

"$job" --tenant acme --input "$show"
sed 's/"manifest_digest":"sha256:4c1d/"manifest_digest":"sha256:5c1d/' "$show" |
	TREE_TENANT=globex "$job" --input -
echo 'rows of the three tenants:'
rows
