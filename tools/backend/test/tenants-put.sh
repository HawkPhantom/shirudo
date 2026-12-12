#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# jobs/tenants-put: two tenants are added; the same again changes
# nothing; a tenant already known beside a new one named twice adds the
# new one once. Then what it refuses, each with a message and nothing
# added: a name with an uppercase letter, a space or 64 characters, one
# that starts with a dot, and wrong usage.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/tenants-put

# run <what> <command>...: run a command, then name its status.
run()
{
	what=$1
	shift
	status=0
	"$@" 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
}

run 'first put' "$job" acme globex
run 'again' "$job" acme globex
run 'a known and a new one twice' "$job" acme initech initech

run 'uppercase' "$job" Acme
run 'a space' "$job" 'ac me'
run 'too long' "$job" "$(printf '%064d' 0 | tr 0 a)"
run 'a leading dot' "$job" .acme
run 'a refused one beside a good one' "$job" umbrella Umbrella
run 'an option' "$job" --check acme
run 'no argument' "$job"
