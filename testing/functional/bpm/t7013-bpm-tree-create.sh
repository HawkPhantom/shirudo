#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7013 -- bpm tree create publishes the first generation of a signed
# tree without operations, which bpm tree show verifies and prints, with
# the trees --accept-from names; refuses a reference that holds a
# publication, its own or another key's, and one whose manifest is served
# without a layer, each without writing to the registry; and takes its
# usage errors before it reads a key. bpm tree append then extends the
# tree from sequence number 1 and carries its accepts list.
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

mkdir -p "$WORK/t7013" &&
ln -s "$REPO/vendor" "$WORK/t7013/vendor" &&
ln -s "$REPO/bpf" "$WORK/t7013/bpf" &&
printf '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\nchar _license[] SEC("license") = "Dual BSD/GPL";\n\nSEC("fentry/do_nanosleep")\nint BPF_PROG(t7013_fn)\n{\n\treturn 0;\n}\n' \
	>"$WORK/t7013/t7013.bpf.c" &&
printf '[package]\nname = "t7013"\n\n[[upatches]]\nsource = "t7013.bpf.c"\n\n[upatches.tree]\nid = "t7013"\n' \
	>"$WORK/t7013/Beefile" ||
	test_skip_all "cannot write the package sources"

test_expect_success 'bpm build packages a upatch with a tree entry' '
	( cd "$WORK" && "$S" bpm build t7013 --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2 &&
	test -s "$WORK/t7013-1.0.0.bee"
'
[ -s "$WORK/t7013-1.0.0.bee" ] || test_done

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
TREE="oci://$REGISTRY/ns/empty"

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

test_expect_success 'tree create takes its usage errors before it reads a key' '
	refused 2 "takes <repository> and --tree-id <id>" &&
	refused 2 "takes <repository> and --tree-id <id>" "$TREE" &&
	refused 2 "takes <repository> and --tree-id <id>" --tree-id empty &&
	refused 2 "unexpected argument" "$TREE" extra --tree-id empty &&
	refused 2 "--tree-id not/a/name is not a package name" "$TREE" \
		--tree-id not/a/name &&
	refused 2 "--accept-from not/a/name is not a package name" "$TREE" \
		--tree-id empty --accept-from not/a/name
'

test_expect_success 'tree create needs readable signing material and an oci:// repository' '
	refused 1 "signing key $WORK/absent/signing_key.pem: No such file or directory" \
		"$TREE" --tree-id empty --keys-dir "$WORK/absent" &&
	[ "$(wc -l <"$WORK/err")" -eq 1 ] &&
	refused 1 "the repository must be oci://registry/repository" \
		"https://$REGISTRY/ns/empty" --tree-id empty --keys-dir "$WORK/keys"
'

test_expect_success 'a tree does not accept nodes from itself' '
	refused 1 "tree empty cannot accept nodes from itself" "$TREE" \
		--tree-id empty --accept-from empty --keys-dir "$WORK/keys" &&
	! test -e "$REG/ns/empty/manifests/stable"
'

test_expect_success 'tree create publishes a signed first generation without operations' '
	create "$TREE" --tree-id empty --keys-dir "$WORK/keys" &&
	grep -qx "oci://$REGISTRY/ns/empty:stable sha256:[0-9a-f]\{64\}" "$WORK/out" &&
	"$S" bpm tree show "$TREE" --cert "$CERT" >"$WORK/show.json" &&
	python3 - "$WORK/show.json" "$WORK/out" <<'"'"'PY'"'"'
import json, sys
shown = json.load(open(sys.argv[1]))
printed = open(sys.argv[2]).read().split()[1]
assert shown["manifest_digest"] == printed, (shown["manifest_digest"], printed)
assert shown["document"] == {"schema": 1, "tree_id": "empty", "generation": 1,
                             "base": {"seq": 0}, "operations": [],
                             "head": {"seq": 0}}, shown["document"]
PY
'

test_expect_success 'a reference that holds a publication is refused' '
	refused 1 "$TREE:stable already holds tree empty" "$TREE" \
		--tree-id empty --keys-dir "$WORK/keys" &&
	[ "$(wc -l <"$WORK/err")" -eq 1 ] &&
	refused 1 "$TREE:stable already holds tree empty" "$TREE" \
		--tree-id another --keys-dir "$WORK/keys" &&
	refused 1 "cannot read the publication at $TREE:stable" "$TREE" \
		--tree-id empty --keys-dir "$WORK/other"
'

test_expect_success 'and so is one whose manifest is served without a layer' '
	layer=$(python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"layers\"][0][\"digest\"])" \
		"$REG/ns/empty/manifests/stable") &&
	mv "$REG/ns/empty/blobs/$layer" "$WORK/layer" &&
	refused 1 "cannot read the publication at $TREE:stable" "$TREE" \
		--tree-id empty --keys-dir "$WORK/keys" &&
	mv "$WORK/layer" "$REG/ns/empty/blobs/$layer"
'

test_expect_success 'another reference of the repository takes a tree of its own' '
	create "$TREE" --tree-id empty-canary --reference canary \
		--keys-dir "$WORK/keys" &&
	grep -q "^oci://$REGISTRY/ns/empty:canary sha256:" "$WORK/out" &&
	"$S" bpm tree show "$TREE" --reference canary --cert "$CERT" |
		grep -q "\"tree_id\":\"empty-canary\"" &&
	[ "$(shown "$TREE" tree_id)" = empty ]
'

test_expect_success 'tree create signs the trees the tree accepts nodes from' '
	create "oci://$REGISTRY/ns/next" --tree-id next --accept-from empty \
		--accept-from empty --accept-from other --keys-dir "$WORK/keys" &&
	[ "$(shown "oci://$REGISTRY/ns/next" accepts)" = "['"'"'empty'"'"', '"'"'other'"'"']" ]
'

test_expect_success 'tree append extends the tree from sequence number 1' '
	! "$S" bpm tree append "$WORK/t7013-1.0.0.bee" "oci://$REGISTRY/ns/next" \
		--keys-dir "$WORK/keys" >/dev/null 2>"$WORK/noid.err" &&
	grep -q "holds tree next; name the tree to extend with --tree-id" \
		"$WORK/noid.err" &&
	"$S" bpm tree append "$WORK/t7013-1.0.0.bee" "oci://$REGISTRY/ns/next" \
		--tree-id next --keys-dir "$WORK/keys" >/dev/null 2>&1 &&
	"$S" bpm tree show "oci://$REGISTRY/ns/next" --cert "$CERT" |
		python3 -c "
import json, sys
doc = json.load(sys.stdin)[\"document\"]
assert doc[\"generation\"] == 2 and doc[\"base\"] == {\"seq\": 0}, doc
assert doc[\"head\"] == {\"seq\": 1} and doc[\"accepts\"] == [\"empty\", \"other\"], doc
assert [(o[\"seq\"], o[\"op\"], o[\"id\"]) for o in doc[\"operations\"]] == [(1, \"add\", \"t7013\")], doc
assert doc[\"parent_manifest_digest\"].startswith(\"sha256:\"), doc"
'

test_done
