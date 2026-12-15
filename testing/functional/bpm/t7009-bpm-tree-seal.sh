#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7009 -- bpm tree append seals a segment that holds --segment-ops
# operations, or that one append would take past 512, tags the sealed
# manifest segment-<k> with its bytes unchanged, and starts the next
# segment at the sealed head with the sealed digest and the history root
# there, recomputed here, and with the tree's snapshot there: the
# operations still in effect, also recomputed here, in a manifest of its
# own under a tag named for its digest, so that two trees of one
# repository each keep theirs. An add that a delete took back from
# every node leaves the snapshot with that delete, one that a delete took
# back from some stays with it, and an append stops at a snapshot that
# is not the one its segment names. An append that would leave a
# snapshot longer than a node reads is refused, and one that deletes
# what fills it is taken. An append is never split; fixes and
# selectors carry across a seal. The XDP class check reaches the adds of
# the sealed segments through the snapshot, an add a later segment
# deleted no longer counts, and it fetches no sealed segment; on a tree
# whose segments name no snapshot it fetches each by digest and verifies
# it as a joining node does.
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

"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"

export SHIRUDO_BUILD="$B" BPM_OCI_SCHEME=http
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

# A package named $1 of one upatch per further name, each an XDP program
# for the device classes $2 or, when $2 is empty, an fentry program, with
# the tree entry lines $3.
package() {
	name=$1 classes=$2 entry=$3
	shift 3
	if [ -n "$classes" ]; then
		program="SEC(\"xdp/$classes\")\nint xdp_pass(struct xdp_md *ctx)\n{\n\treturn XDP_PASS;\n}"
	else
		program="SEC(\"fentry/do_nanosleep\")\nint BPF_PROG(fn)\n{\n\treturn 0;\n}"
	fi
	mkdir -p "$WORK/$name" &&
	ln -s "$REPO/vendor" "$WORK/$name/vendor" &&
	ln -s "$REPO/bpf" "$WORK/$name/bpf" &&
	printf '[package]\nname = "%s"\n' "$name" >"$WORK/$name/Beefile" &&
	for id in "$@"; do
		printf '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\nchar _license[] SEC("license") = "Dual BSD/GPL";\n\n%b\n' \
			"$program" >"$WORK/$name/$id.bpf.c" &&
		printf '\n[[upatches]]\nsource = "%s.bpf.c"\n\n[upatches.tree]\nid = "%s"\n%b' \
			"$id" "$id" "$entry" >>"$WORK/$name/Beefile" || return 1
	done &&
	( cd "$WORK" && "$S" bpm build "$name" --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2
}

SITE_A='\n[upatches.tree.selector.labels]\nsite = ["a"]\n'
test_expect_success 'bpm build packages the upatches the appends publish' '
	package t7009a "" \
		"fixes = [\"EXAMPLE-0102\", \"EXAMPLE-0101\"]$SITE_A" t7009a &&
	package t7009m "" "" t7009m1 t7009m2 t7009m3 &&
	package t7009md "" "$SITE_A" t7009m1 &&
	package t7009xa 2 "$SITE_A" t7009xa &&
	package t7009xb 2 "$SITE_A" t7009xb
'
for p in t7009a t7009m t7009md t7009xa t7009xb; do
	[ -s "$WORK/$p-1.0.0.bee" ] || test_done
done

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
REG="$WORK/registry"
LOG="$WORK/requests.log"
python3 ./helper/test-oci-registry.py --root "$REG" --port "$PORT" --writable \
	--log "$LOG" --ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done

# Append package $1 to repository ns/$2 with the options that follow.
append() {
	pkg=$1 tree=$2
	shift 2
	"$S" bpm tree append "$WORK/$pkg-1.0.0.bee" \
		"oci://127.0.0.1:$PORT/ns/$tree" --tree-id "$tree" \
		--keys-dir "$WORK/keys" "$@" >"$WORK/out" 2>"$WORK/err"
}

# The checks of the segments of a tree, read from the registry files.
cat >"$WORK/segments.py" <<\PY
import hashlib, json, pathlib

DOC = "application/vnd.shirudo.upatch.tree.v1+json"
SIG = "application/vnd.shirudo.upatch.tree.signature.v1"
SNAPSHOT = "application/vnd.shirudo.upatch.tree.snapshot.v1"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def layer(manifest, media):
    return [l for l in json.loads(manifest)["layers"]
            if l["mediaType"] == media][0]["digest"]


def segment(repo, ref):
    manifest = (repo / "manifests" / ref).read_bytes()
    document = (repo / "blobs" / layer(manifest, DOC)).read_bytes()
    return {"digest": sha(manifest), "manifest": manifest,
            "document": document, "doc": json.loads(document)}


def op_digest(op):
    canonical = {k: v for k, v in op.items()
                 if k not in ("operation_digest", "fixes")}
    return sha(json.dumps(canonical, separators=(",", ":")).encode())


def history(ops):
    root = bytes(32)
    for op in ops:
        step = b"shirudo-tree-history\0" + root
        root = hashlib.sha256(step + bytes.fromhex(op["operation_digest"][7:])).digest()
    return root.hex()


def covers(outer, inner):
    """Whether every node selector inner matches, outer matches too."""
    for key, want in outer.items():
        have = inner.get(key)
        if have is None:
            return False
        if isinstance(want, dict):
            if not covers(want, have):
                return False
        elif not set(have) <= set(want):
            return False
    return True


def in_effect(ops):
    """The operations a snapshot keeps of ops, as the format page says."""
    kept = []
    for i, op in enumerate(ops):
        if op["op"] == "add":
            if any(d["op"] == "delete" and d["id"] == op["id"] and
                   covers(d.get("selector", {}), op.get("selector", {}))
                   for d in ops[i + 1:]):
                continue
        elif not any(k["op"] == "add" and k["id"] == op["id"] for k in kept):
            continue
        kept.append({k: v for k, v in op.items() if k != "fixes"})
    return kept


def snapshot(repo, doc, ops):
    """The snapshot the segment doc names, checked against the ops before it."""
    base = doc["base"]
    named = base["snapshot"]
    manifest = (repo / "manifests" / named["manifest_digest"]).read_bytes()
    assert sha(manifest) == named["manifest_digest"], named
    tag = repo / "manifests" / ("snapshot-" + named["manifest_digest"][7:])
    assert tag.read_bytes() == manifest, base
    m = json.loads(manifest)
    assert m["artifactType"] == SNAPSHOT, m
    assert [l["mediaType"] for l in m["layers"]] == [SNAPSHOT + "+json"], m
    body = (repo / "blobs" / m["layers"][0]["digest"]).read_bytes()
    assert sha(body) == m["layers"][0]["digest"], m
    assert len(body) == m["layers"][0]["size"], m
    snap = json.loads(body)
    assert snap == {"schema": 1, "tree_id": doc["tree_id"],
                    "seq": base["seq"], "history_root": base["history_root"],
                    "operations": in_effect(ops)}, snap
    assert named["operations"] == len(snap["operations"]), named
    return snap


def walk(repo, ref="stable", snapshots=True):
    """Every segment, oldest first, each checked against its successor."""
    chain = [segment(repo, ref)]
    while chain[0]["doc"]["base"]["seq"]:
        succ = chain[0]["doc"]
        pred = segment(repo, succ["base"]["segment_manifest_digest"])
        assert pred["digest"] == succ["base"]["segment_manifest_digest"], pred
        assert pred["doc"]["head"]["seq"] == succ["base"]["seq"], succ
        assert pred["doc"]["generation"] < succ["generation"], succ
        assert pred["doc"]["tree_id"] == succ["tree_id"], succ
        chain.insert(0, pred)
    ops = []
    for k, seg in enumerate(chain):
        doc = seg["doc"]
        base = doc["base"]
        assert base["seq"] == len(ops), (k, base)
        if base["seq"]:
            assert set(base) == {"seq", "segment_manifest_digest",
                                 "history_root"} | (
                                     {"snapshot"} if snapshots else set()), base
            assert base["history_root"] == history(ops), (k, base)
            if snapshots:
                seg["snapshot"] = snapshot(repo, doc, ops)
        else:
            assert base == {"seq": 0}, base
        for i, op in enumerate(doc["operations"]):
            assert op["seq"] == base["seq"] + 1 + i, op
            assert op["operation_digest"] == op_digest(op), op
        assert doc["head"]["seq"] == base["seq"] + len(doc["operations"]), doc
        ops += doc["operations"]
        if k + 1 < len(chain):
            tag = repo / "manifests" / f"segment-{k + 1}"
            assert tag.read_bytes() == seg["manifest"], k
    assert not (repo / "manifests" / f"segment-{len(chain)}").exists()
    return chain
PY

# Run the Python on standard input with the checks above and $@ as its
# arguments.
segments() {
	python3 - "$WORK" "$REG/ns" "$@"
}

test_expect_success 'appends fill a segment of --segment-ops operations' '
	append t7009a seal --segment-ops 2 &&
	append t7009a seal --segment-ops=2 &&
	cp "$REG/ns/seal/manifests/stable" "$WORK/sealed.manifest" &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "seal")
	assert len(chain) == 1, chain
	doc = chain[0]["doc"]
	assert doc["generation"] == 2 and doc["head"] == {"seq": 2}, doc
	PY
'

test_expect_success 'appending to a full segment seals and tags it' '
	append t7009a seal --segment-ops 2 &&
	grep -q "^oci://127.0.0.1:$PORT/ns/seal:stable sha256:" "$WORK/out" &&
	test ! -s "$WORK/err" &&
	cmp -s "$WORK/sealed.manifest" "$REG/ns/seal/manifests/segment-1" &&
	segments "$WORK/sealed.manifest" <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	repo = pathlib.Path(sys.argv[2]) / "seal"
	sealed = pathlib.Path(sys.argv[3]).read_bytes()
	chain = s.walk(repo)
	assert len(chain) == 2, chain
	old, new = chain[0], chain[1]["doc"]
	assert old["manifest"] == sealed, "the sealed manifest moved"
	assert (repo / "manifests" / old["digest"]).read_bytes() == sealed
	assert new["generation"] == 3 and new["parent_manifest_digest"] == old["digest"], new
	base = {k: v for k, v in new["base"].items() if k != "snapshot"}
	assert base == {"seq": 2, "segment_manifest_digest": old["digest"],
	                "history_root": s.history(old["doc"]["operations"])}, new
	assert [op["seq"] for op in new["operations"]] == [3], new
	snap = chain[1]["snapshot"]["operations"]
	assert [(op["seq"], op["op"], op["id"]) for op in snap] == [
	    (1, "add", "t7009a"), (2, "add", "t7009a")], snap
	assert all("fixes" not in op for op in snap), snap
	PY
'

test_expect_success 'an append of several operations is not split' '
	append t7009m seal --segment-ops 2 &&
	test ! -e "$REG/ns/seal/manifests/segment-2" &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "seal")
	assert len(chain) == 2, chain
	ops = chain[1]["doc"]["operations"]
	assert [(op["seq"], op["id"]) for op in ops] == [
	    (3, "t7009a"), (4, "t7009m1"), (5, "t7009m2"), (6, "t7009m3")], ops
	PY
'

test_expect_success '--segment-ops changed between appends is honoured' '
	append t7009a seal --segment-ops 8 &&
	test ! -e "$REG/ns/seal/manifests/segment-2" &&
	cp "$REG/ns/seal/manifests/stable" "$WORK/sealed2.manifest" &&
	append t7009a seal --segment-ops=5 &&
	cmp -s "$WORK/sealed2.manifest" "$REG/ns/seal/manifests/segment-2" &&
	append t7009a seal &&
	test ! -e "$REG/ns/seal/manifests/segment-3" &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "seal")
	assert [(c["doc"]["base"]["seq"], c["doc"]["head"]["seq"]) for c in chain] == [
	    (0, 2), (2, 7), (7, 9)], chain
	assert chain[2]["doc"]["generation"] == 7, chain[2]["doc"]
	PY
'

test_expect_success 'fixes and selectors survive across a seal' '
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "seal")
	adds = [op for c in chain for op in c["doc"]["operations"]
	        if op["id"] == "t7009a"]
	assert [op["seq"] for op in adds] == [1, 2, 3, 7, 8, 9], adds
	for op in adds:
	    assert op["fixes"] == ["EXAMPLE-0101", "EXAMPLE-0102"], op
	    assert op["selector"] == {"labels": {"site": ["a"]}}, op
	    assert op["artifact"] == adds[0]["artifact"], op
	PY
'

test_expect_success 'a seal an earlier run tagged keeps its tag' '
	append t7009a retag --segment-ops 1 &&
	cp "$REG/ns/retag/manifests/stable" "$REG/ns/retag/manifests/segment-1" &&
	append t7009a retag --segment-ops 1 &&
	test ! -e "$REG/ns/retag/manifests/segment-2" &&
	append t7009a retag --segment-ops 1 &&
	test -e "$REG/ns/retag/manifests/segment-2" &&
	test ! -e "$REG/ns/retag/manifests/segment-3" &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "retag")
	assert len(chain) == 3, chain
	PY
'

# The operations of the snapshot the newest segment of ns/$1 names.
snapshot_ops() {
	segments "$1" <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / sys.argv[3])
	print(" ".join("%d:%s:%s" % (op["seq"], op["op"], op["id"])
	               for op in chain[-1]["snapshot"]["operations"]))
	PY
}

test_expect_success 'a delete that reaches some of an add'"'"'s nodes stays in the snapshot with it' '
	append t7009m part --segment-ops 3 &&
	append t7009md part --segment-ops 3 --op delete &&
	test "$(snapshot_ops part)" = "1:add:t7009m1 2:add:t7009m2 3:add:t7009m3" &&
	append t7009a part --segment-ops 1 &&
	test "$(snapshot_ops part)" = \
		"1:add:t7009m1 2:add:t7009m2 3:add:t7009m3 4:delete:t7009m1"
'

test_expect_success 'a delete that reaches every node of an add leaves the snapshot with it' '
	append t7009m part --segment-ops 1 --op delete &&
	test "$(snapshot_ops part)" = \
		"1:add:t7009m1 2:add:t7009m2 3:add:t7009m3 4:delete:t7009m1 5:add:t7009a" &&
	append t7009a part --segment-ops 1 &&
	test "$(snapshot_ops part)" = "5:add:t7009a" &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "part")
	assert chain[-1]["doc"]["base"]["snapshot"]["operations"] == 1, chain[-1]
	PY
'

test_expect_success 'a generation that seals nothing names the snapshot of its segment again' '
	before=$(snapshot_ops part) &&
	ls "$REG/ns/part/manifests" | grep "^snapshot-" >"$WORK/tags" &&
	append t7009a part --segment-ops 8 &&
	test "$(snapshot_ops part)" = "$before" &&
	ls "$REG/ns/part/manifests" | grep "^snapshot-" | cmp -s - "$WORK/tags"
'

test_expect_success 'an append stops at a snapshot that is not the one its segment names' '
	names=$(segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "part")
	print(*(seg["doc"]["base"]["snapshot"]["manifest_digest"]
	        for seg in chain[-2:]))
	PY
	) &&
	earlier=${names% *} named=${names#* } &&
	test "$earlier" != "$named" &&
	cp "$REG/ns/part/manifests/$named" "$WORK/named.manifest" &&
	cp "$REG/ns/part/manifests/stable" "$WORK/part.manifest" &&
	cp "$REG/ns/part/manifests/$earlier" "$REG/ns/part/manifests/$named" &&
	! append t7009a part --segment-ops 8 &&
	grep -q "^bpm tree append: the snapshot $named of tree part at seq 8 cannot be read or is not the one its segment names\$" \
		"$WORK/err" &&
	cmp -s "$WORK/part.manifest" "$REG/ns/part/manifests/stable" &&
	rm "$REG/ns/part/manifests/$named" &&
	! append t7009a part --segment-ops 8 &&
	cmp -s "$WORK/part.manifest" "$REG/ns/part/manifests/stable" &&
	cp "$WORK/named.manifest" "$REG/ns/part/manifests/$named" &&
	append t7009a part --segment-ops 8
'

test_expect_success 'two trees of one repository each keep the snapshot their segment names' '
	for tree in one two; do
		for generation in 1 2; do
			"$S" bpm tree append "$WORK/t7009a-1.0.0.bee" \
				"oci://127.0.0.1:$PORT/ns/both" --tree-id "$tree" \
				--reference "$tree" --segment-ops 1 \
				--keys-dir "$WORK/keys" >"$WORK/out" 2>"$WORK/err" ||
				exit 1
		done
	done &&
	test "$(ls "$REG/ns/both/manifests" | grep -c "^snapshot-")" = 2 &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	repo = pathlib.Path(sys.argv[2]) / "both"
	named = set()
	for tree in ("one", "two"):
	    doc = s.segment(repo, tree)["doc"]
	    assert doc["tree_id"] == tree and doc["base"]["seq"] == 1, doc
	    sealed = s.segment(repo, doc["base"]["segment_manifest_digest"])
	    s.snapshot(repo, doc, sealed["doc"]["operations"])
	    named.add(doc["base"]["snapshot"]["manifest_digest"])
	assert len(named) == 2, named
	PY
'

test_expect_success '--segment-ops outside 1 to 512 is refused' '
	cp "$REG/ns/seal/manifests/stable" "$WORK/before.manifest" &&
	for n in 0 513 -1 1x; do
		! append t7009a seal --segment-ops "$n" &&
		grep -qx "bpm tree append: --segment-ops takes a number from 1 to 512" \
			"$WORK/err" || exit 1
	done &&
	! append t7009a seal --segment-ops "" &&
	grep -qx "bpm tree append: --segment-ops takes a value, not an empty one" \
		"$WORK/err" &&
	cmp -s "$WORK/before.manifest" "$REG/ns/seal/manifests/stable"
'

# Publish at ns/$1:stable the first segment of $2 operations, copies of
# the first operation of ns/seal at the next sequence numbers, signed
# with the operator key; with $3, the last one's digest is wrong.
synthetic() {
	python3 - "$WORK" "$REG/ns" "$@" <<-\PY &&
	import sys; sys.path.insert(0, sys.argv[1])
	import json, pathlib, segments as s
	work, ns = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
	n, bad = int(sys.argv[4]), len(sys.argv) > 5
	op = s.walk(ns / "seal")[0]["doc"]["operations"][0]
	ops = []
	for seq in range(1, n + 1):
	    o = {k: v for k, v in op.items() if k not in ("fixes", "operation_digest")}
	    o["seq"] = seq
	    o["operation_digest"] = s.op_digest(o)
	    ops.append(o)
	if bad:
	    ops[-1]["operation_digest"] = ops[0]["operation_digest"]
	doc = {"schema": 1, "tree_id": sys.argv[3], "generation": 1,
	       "base": {"seq": 0}, "operations": ops, "head": {"seq": n}}
	(work / "synthetic.json").write_bytes(
	    json.dumps(doc, separators=(",", ":")).encode())
	PY
	openssl cms -sign -binary -md sha512 -in "$WORK/synthetic.json" \
		-signer "$WORK/keys/cert.der" -inkey "$WORK/keys/signing_key.pem" \
		-outform DER -out "$WORK/synthetic.sig" -nosmimecap -nocerts -keyid &&
	python3 - "$WORK" "$REG/ns" "$1" <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import json, pathlib, segments as s
	work, ns = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
	repo = ns / sys.argv[3]
	(repo / "manifests").mkdir(parents=True)
	(repo / "blobs").mkdir()
	manifest = json.loads((ns / "seal" / "manifests" / "segment-1").read_bytes())
	for l in manifest["layers"]:
	    body = (work / ("synthetic.json" if l["mediaType"] == s.DOC
	                    else "synthetic.sig")).read_bytes()
	    l["digest"], l["size"] = s.sha(body), len(body)
	    (repo / "blobs" / l["digest"]).write_bytes(body)
	config = manifest["config"]["digest"]
	(repo / "blobs" / config).write_bytes((ns / "seal" / "blobs" / config).read_bytes())
	raw = json.dumps(manifest, separators=(",", ":")).encode()
	(repo / "manifests" / "stable").write_bytes(raw)
	(repo / "manifests" / s.sha(raw)).write_bytes(raw)
	PY
}

test_expect_success 'an append that fills a segment to 512 does not seal' '
	synthetic full 509 &&
	append t7009m full --segment-ops 512 &&
	append t7009a full --segment-ops 512 &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "full")
	assert [(c["doc"]["base"]["seq"], c["doc"]["head"]["seq"]) for c in chain] == [
	    (0, 512), (512, 513)], chain
	PY
'

test_expect_success 'an append that would pass 512 operations seals first' '
	synthetic over 510 &&
	cp "$REG/ns/over/manifests/stable" "$WORK/over.manifest" &&
	append t7009m over --segment-ops 512 &&
	cmp -s "$WORK/over.manifest" "$REG/ns/over/manifests/segment-1" &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "over")
	assert [(c["doc"]["base"]["seq"], c["doc"]["head"]["seq"]) for c in chain] == [
	    (0, 510), (510, 513)], chain
	PY
'

# The tree entry lines of a selector as long as one may be, 64 labels of
# 16 values of 255 bytes each, which makes an operation of 275 KiB: 29
# of them fit the 8 MiB a node reads of a snapshot and 30 do not.
WIDE=$(python3 -c '
print("\n[upatches.tree.selector.labels]")
for k in range(64):
    print("%s = [%s]" % (("k%02d" % k).ljust(255, "k"),
                         ", ".join("\"%s\"" % ("v%02d" % v).ljust(255, "v")
                                   for v in range(16))))
')
WIDE_IDS=
for i in 0 1 2 3 4 5 6 7 8 9; do
	WIDE_IDS="$WIDE_IDS t7009w$i"
done

test_expect_success 'an append that would leave a snapshot longer than a node reads is refused' '
	package t7009w "" "$WIDE" $WIDE_IDS &&
	append t7009w wide --segment-ops 10 &&
	append t7009w wide --segment-ops 10 &&
	cp "$REG/ns/wide/manifests/stable" "$WORK/wide.manifest" &&
	ls "$REG/ns/wide/manifests" >"$WORK/wide.names" &&
	! append t7009w wide --segment-ops 10 &&
	grep -qx "bpm tree append: tree wide would have a snapshot longer than 8388608 bytes; delete upatches it no longer needs from every node they reach first" \
		"$WORK/err" &&
	cmp -s "$WORK/wide.manifest" "$REG/ns/wide/manifests/stable" &&
	ls "$REG/ns/wide/manifests" | cmp -s - "$WORK/wide.names"
'

test_expect_success 'an append that deletes what fills the snapshot is taken' '
	append t7009w wide --segment-ops 10 --op delete &&
	append t7009a wide --segment-ops 10 &&
	test "$(snapshot_ops wide)" = "" &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "wide")
	assert [(c["doc"]["base"]["seq"], c["doc"]["head"]["seq"]) for c in chain] == [
	    (0, 10), (10, 20), (20, 30), (30, 31)], chain
	PY
'

test_expect_success 'an append to a segment that does not verify is refused' '
	synthetic bad 3 wrong &&
	cp "$REG/ns/bad/manifests/stable" "$WORK/bad.manifest" &&
	! append t7009a bad &&
	grep -qx "bpm tree append: the publication at oci://127.0.0.1:$PORT/ns/bad:stable does not verify" \
		"$WORK/err" &&
	cmp -s "$WORK/bad.manifest" "$REG/ns/bad/manifests/stable"
'

# Every request of the last append for a segment before the one it had
# in hand, the stable manifest $2 of ns/$1 before it: a manifest by
# digest, or its document or signature.
sealed_requests() {
	python3 - "$WORK" "$REG/ns" "$1" "$2" "$LOG" "${3:-}" <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import json, pathlib, segments as s
	repo = pathlib.Path(sys.argv[2]) / sys.argv[3]
	hand = pathlib.Path(sys.argv[4]).read_bytes()
	base = json.loads((repo / "blobs" / s.layer(hand, s.DOC)).read_bytes())["base"]
	paths = set()
	for seg in s.walk(repo, snapshots=not sys.argv[6]):
	    if seg["doc"]["head"]["seq"] > base["seq"]:
	        break
	    paths.add("manifests/" + seg["digest"])
	    for l in json.loads(seg["manifest"])["layers"]:
	        paths.add("blobs/" + l["digest"])
	for line in pathlib.Path(sys.argv[5]).read_text().splitlines():
	    method, path, _ = line.split("\t")
	    if any(path.endswith("/" + p) for p in paths):
	        print(method, path)
	PY
}

test_expect_success 'an XDP add whose class a live add of a sealed segment selects is refused' '
	append t7009xa xdp --segment-ops 1 &&
	append t7009a xdp --segment-ops 1 &&
	cp "$REG/ns/xdp/manifests/stable" "$WORK/xdp.manifest" &&
	! append t7009xb xdp --segment-ops 1 &&
	grep -q "t7009xb and t7009xa (seq 1) both select XDP device classes 2 " \
		"$WORK/err" &&
	cmp -s "$WORK/xdp.manifest" "$REG/ns/xdp/manifests/stable" &&
	test ! -e "$REG/ns/xdp/manifests/segment-2" &&
	! ls "$REG/ns/xdp/manifests" | grep -q "upatch-t7009xb"
'

test_expect_success 'an XDP add is taken once a later segment deleted the earlier add' '
	append t7009xa xdp --segment-ops 1 --op delete &&
	append t7009xb xdp --segment-ops 1 &&
	segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	chain = s.walk(pathlib.Path(sys.argv[2]) / "xdp")
	ops = [(op["seq"], op["op"], op["id"]) for c in chain for op in c["doc"]["operations"]]
	assert ops == [(1, "add", "t7009xa"), (2, "add", "t7009a"),
	               (3, "delete", "t7009xa"), (4, "add", "t7009xb")], ops
	assert len(chain) == 4, chain
	PY
'

test_expect_success 'an add without XDP classes fetches no sealed segment' '
	cp "$REG/ns/xdp/manifests/stable" "$WORK/hand.manifest" &&
	: >"$LOG" &&
	append t7009a xdp --segment-ops 1 &&
	test -e "$REG/ns/xdp/manifests/segment-4" &&
	sealed_requests xdp "$WORK/hand.manifest" >"$WORK/fetched" &&
	test ! -s "$WORK/fetched" &&
	cp "$REG/ns/xdp/manifests/stable" "$WORK/hand.manifest" &&
	: >"$LOG" &&
	append t7009a xdp --segment-ops 64 &&
	test ! -e "$REG/ns/xdp/manifests/segment-5" &&
	sealed_requests xdp "$WORK/hand.manifest" >"$WORK/fetched" &&
	test ! -s "$WORK/fetched" &&
	! grep -q "manifests/segment-" "$LOG"
'

# Copy ns/xdp to ns/old as a publisher that wrote no snapshot left it:
# every segment without its snapshot, naming the copy of the one before,
# signed with the operator key.
without_snapshots() {
	cp -R "$REG/ns/xdp" "$REG/ns/old" &&
	python3 - "$WORK" "$REG/ns" <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import json, pathlib, subprocess, segments as s
	work, repo = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]) / "old"
	chain = s.walk(repo)
	before = None
	for k, seg in enumerate(chain):
	    doc = seg["doc"]
	    if before:
	        del doc["base"]["snapshot"]
	        doc["base"]["segment_manifest_digest"] = before
	    body = json.dumps(doc, separators=(",", ":")).encode()
	    (work / "old.json").write_bytes(body)
	    subprocess.run(["openssl", "cms", "-sign", "-binary", "-md", "sha512",
	                    "-in", work / "old.json",
	                    "-signer", work / "keys" / "cert.der",
	                    "-inkey", work / "keys" / "signing_key.pem",
	                    "-outform", "DER", "-out", work / "old.sig",
	                    "-nosmimecap", "-nocerts", "-keyid"], check=True)
	    manifest = json.loads(seg["manifest"])
	    for l in manifest["layers"]:
	        blob = body if l["mediaType"] == s.DOC else (work / "old.sig").read_bytes()
	        l["digest"], l["size"] = s.sha(blob), len(blob)
	        (repo / "blobs" / l["digest"]).write_bytes(blob)
	    raw = json.dumps(manifest, separators=(",", ":")).encode()
	    before = s.sha(raw)
	    (repo / "manifests" / before).write_bytes(raw)
	    last = k + 1 == len(chain)
	    (repo / "manifests" / ("stable" if last else f"segment-{k + 1}")).write_bytes(raw)
	s.walk(repo, snapshots=False)
	PY
}

# Append package $1 to ns/old, the copy of tree xdp.
append_old() {
	"$S" bpm tree append "$WORK/$1-1.0.0.bee" \
		"oci://127.0.0.1:$PORT/ns/old" --tree-id xdp \
		--keys-dir "$WORK/keys" >"$WORK/out" 2>"$WORK/err"
}

test_expect_success 'an XDP add reads the snapshot and fetches no sealed segment' '
	without_snapshots &&
	cp "$REG/ns/xdp/manifests/stable" "$WORK/hand.manifest" &&
	: >"$LOG" &&
	append t7009xb xdp &&
	sealed_requests xdp "$WORK/hand.manifest" >"$WORK/fetched" &&
	test ! -s "$WORK/fetched" &&
	! grep -q "manifests/segment-" "$LOG"
'

test_expect_success 'on a tree without snapshots an XDP add fetches every sealed segment by digest' '
	cp "$REG/ns/old/manifests/stable" "$WORK/hand.manifest" &&
	: >"$LOG" &&
	append_old t7009xb &&
	sealed_requests old "$WORK/hand.manifest" old >"$WORK/fetched" &&
	test "$(grep -c "^GET .*/manifests/sha256:" "$WORK/fetched")" -eq 4
'

test_expect_success 'on a tree without snapshots an XDP add refuses a sealed segment that is not the one named' '
	first=$(segments <<-\PY
	import sys; sys.path.insert(0, sys.argv[1])
	import pathlib, segments as s
	print(s.walk(pathlib.Path(sys.argv[2]) / "old", snapshots=False)[0]["digest"])
	PY
	) &&
	cp "$REG/ns/old/manifests/$first" "$WORK/first.manifest" &&
	cp "$REG/ns/old/manifests/segment-2" "$REG/ns/old/manifests/$first" &&
	cp "$REG/ns/old/manifests/stable" "$WORK/old.manifest" &&
	! append_old t7009xb &&
	grep -qx "bpm tree append: the sealed segment $first, which ends at seq 1, does not verify" \
		"$WORK/err" &&
	cmp -s "$WORK/old.manifest" "$REG/ns/old/manifests/stable" &&
	cp "$WORK/first.manifest" "$REG/ns/old/manifests/$first"
'

test_done
