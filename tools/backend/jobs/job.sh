#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# jobs/job.sh -- what the jobs share, read by each with its name in
# prog: its messages, its scratch directory and the commands it runs.

work=

die()
{
	printf '%s: %s\n' "$prog" "$1" >&2
	exit 1
}

cleanup()
{
	[ -z "$work" ] || rm -rf "$work"
}

# make_work: a scratch directory in work that leaves with the job.
make_work()
{
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM
	work=$(mktemp -d)
}

client()
{
	# shellcheck disable=SC2086 # a command with its options, to be split
	${CLICKHOUSE_CLIENT:-clickhouse-client} "$@"
}

s3()
{
	# shellcheck disable=SC2086 # a command with its options, to be split
	${S3_CLIENT:-aws} "$@"
}

# insert <table> <rows.jsonl>: load the rows, none when the file is empty.
insert()
{
	[ -s "$2" ] || return 0
	client --query "INSERT INTO shirudo.$1 FORMAT JSONEachRow" <"$2" ||
		die "cannot insert into shirudo.$1"
}

# tenant_valid <name>: whether the name is a tenant's, a lowercase
# letter or digit and up to 62 of a-z, 0-9, ., _ and -.
tenant_valid()
{
	case $1 in
	*'
'*) return 1 ;;
	esac
	printf '%s\n' "$1" | LC_ALL=C grep -Eqx '[a-z0-9][a-z0-9._-]{0,62}'
}

# tenant_known <tenant>: end the job unless shirudo.tenants holds the
# tenant, with nothing loaded.
tenant_known()
{
	known=$(client --param_tenant="$1" --query 'SELECT count()
		FROM shirudo.tenants FINAL WHERE tenant = {tenant:String}' </dev/null) ||
		die 'cannot read shirudo.tenants, nothing loaded'
	[ "$known" -gt 0 ] ||
		die "the tenant $1 is not known; add it with tenants-put, nothing loaded"
}
