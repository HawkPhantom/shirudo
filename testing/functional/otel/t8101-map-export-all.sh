#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-map-export
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PIN="/run/shirudo/bpffs/upatches/$NAME/link"
WORK=$(mktemp -d)
SERVER=""
JSON_DIR=/tmp/shirudo-test-jsonl
export SHIRUDO_TEST_OTEL_PORT=5444
restore() {
	[ -n "$SERVER" ] && kill "$SERVER" >/dev/null 2>&1 || true
	[ -n "$SERVER" ] && wait "$SERVER" 2>/dev/null || true
	if [ -e "$PIN" ]; then "$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null 2>&1 || true; fi
	rm -rf "$JSON_DIR" "$WORK"
}
trap restore EXIT
mkdir "$JSON_DIR" || exit 1
[ -s "$LOAD" ] || test_skip_all "missing map-export fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing map-export unload fixture"

cat >"$WORK/check-maps.py" <<'PY'
import json, sys
records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
log = next(r for r in records if isinstance(r, dict) and r.get("map") == "first")
metric = next(r for r in records if isinstance(r, list))
assert log["upatch"] == sys.argv[2]
assert log["schema"] == 1
assert isinstance(log["data"], dict)
assert metric[0]["name"] == "shirudo.map_export.second"
PY
cat >"$WORK/otel.py" <<'PY'
import http.server, json, os, pathlib, sys
port_file, meta_file = map(pathlib.Path, sys.argv[1:3])
paths, tenants = [], []
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        paths.append(self.path); tenants.append(self.headers.get("X-Tenant-ID", ""))
        meta_file.write_text(json.dumps({"paths": paths, "tenants": tenants}))
        body = b"{}"; self.send_response(200)
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body); self.server.done = len(paths) >= 4
    def log_message(self, *args): pass
server = http.server.HTTPServer(("127.0.0.1", int(os.environ.get("SHIRUDO_TEST_OTEL_PORT", "0"))), Handler)
server.done = False; server.timeout = 5; port_file.write_text(str(server.server_port))
while not server.done: server.handle_request()
PY
cat >"$WORK/check-otel.py" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(meta["paths"]) == 4, meta
assert meta["tenants"] == ["tenant-config-0000"] * 2 + ["tenant-uuid-1234"] * 2, meta
assert sum(p.endswith("/v1/logs") for p in meta["paths"]) == 2
assert sum(p.endswith("/v1/metrics") for p in meta["paths"]) == 2
PY

test_expect_success '--all exports one detailed JSON record per loaded map' '
	"$SHIRUDO_BIN" upatch load "$LOAD" --no-precheck >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" upatch map --all --json="$WORK/maps.ndjson" &&
	python3 "$WORK/check-maps.py" "$WORK/maps.ndjson" "$NAME"
'

test_expect_success 'configured JSON-lines output appends one valid record per map' '
	"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/config-jsonl" &&
	"$SHIRUDO_BIN" upatch map --all &&
	"$SHIRUDO_BIN" upatch map --all &&
	python3 - "$JSON_DIR/maps.ndjson" <<'\''PY'\''
import json, sys
records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
assert len(records) == 4
assert sum(isinstance(record, dict) and record.get("map") == "first"
           for record in records) == 2
assert sum(isinstance(record, list) for record in records) == 2
PY
'

test_expect_success 'configured JSON-lines output reports an unwritable destination' '
	"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/config-jsonl-bad" &&
	! "$SHIRUDO_BIN" upatch map --all >/dev/null 2>&1
'

test_expect_success '--all auto exports mixed metric and log maps' '
	python3 "$WORK/otel.py" "$WORK/otel.port" "$WORK/otel.meta" &
	SERVER=$!;
	i=0; while test ! -s "$WORK/otel.port" && test "$i" -lt 100; do i=$((i+1)); sleep .02; done;
	test -s "$WORK/otel.port" &&
	port=$(cat "$WORK/otel.port") &&
	"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/config-otel" &&
	"$SHIRUDO_BIN" upatch map --all --otel --otel-endpoint="http://127.0.0.1:$port/base" &&
	"$SHIRUDO_BIN" upatch map --all --otel --tenant-id=tenant-uuid-1234 --otel-endpoint="http://127.0.0.1:$port/base";
	kill "$SERVER" >/dev/null 2>&1 || true; wait "$SERVER" 2>/dev/null || true; SERVER="";
	python3 "$WORK/check-otel.py" "$WORK/otel.meta"
'

# One map sends the tenant token too. config-enroll-local names a token
# file, config-otel none; the sink keeps each request's Authorization.
cat >"$WORK/auth.py" <<'PY'
import http.server, os, pathlib, sys
port_file, auth_file = map(pathlib.Path, sys.argv[1:3])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        auth_file.write_text(self.headers.get("Authorization", "none"))
        body = b"{}"; self.send_response(200)
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body); self.server.done = True
    def log_message(self, *args): pass
server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
server.done = False; server.timeout = 5; port_file.write_text(str(server.server_port))
while not server.done: server.handle_request()
PY

# export_one <config image>: send the map first once, its Authorization
# header to $WORK/auth.
export_one() {
	rm -f "$WORK/auth.port" "$WORK/auth" &&
	"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/$1" >/dev/null &&
	{ python3 "$WORK/auth.py" "$WORK/auth.port" "$WORK/auth" & SERVER=$!; } &&
	i=0 && while test ! -s "$WORK/auth.port" && test "$i" -lt 100; do i=$((i+1)); sleep .02; done &&
	"$SHIRUDO_BIN" upatch map "$NAME" first --otel \
		--otel-endpoint="http://127.0.0.1:$(cat "$WORK/auth.port")/base"
	status=$?
	kill "$SERVER" >/dev/null 2>&1 || true; wait "$SERVER" 2>/dev/null || true; SERVER=""
	return "$status"
}

test_expect_success 'one map is sent with the tenant token tenant.token_file names' '
	export_one config-enroll-local &&
	python3 - "$WORK/auth" <<'\''PY'\''
import re, sys
auth = open(sys.argv[1]).read()
assert re.fullmatch(r"Bearer [A-Za-z0-9._~+/-]{22,256}=*", auth), auth
PY
'

test_expect_success 'one map is sent without a token when no token file is set' '
	export_one config-otel &&
	test "$(cat "$WORK/auth")" = none
'

test_done
