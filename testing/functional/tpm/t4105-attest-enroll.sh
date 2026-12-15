#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4105 -- attest enroll against an enrollment service: enroll-mock.py,
# which the test starts on 127.0.0.1 and stops again, with the aws provider. The test plays the EC2 API: the instance
# ID is a board asset tag it mounts where the command reads it, in a
# mount namespace of the command's own, and the endorsement key the
# service vouches for is the one shirudo attest reports. attest enroll
# holds the config operation lock while it waits for the service, and
# every shirudo command on the target takes that lock, so the test makes
# the credential challenge with attest challenge before it starts the
# service and verifies the answer the service kept with attest verify
# afterwards, which proves the TPM activated the credential. The cases go
# from failures, which write no marker, to an enrollment, which writes
# one, then an enrolled node, which asks no more, and --force.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
M=$(pwd)/helper
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/config-enroll-local" \
	>/dev/null 2>&1 || test_skip_all "cannot activate the config-enroll-local image"
FIXTURES=$SHIRUDO_TEST_KEY_FIXTURES
INSTANCE=i-0af01c0123456789a
URL=https://127.0.0.1:15447
MARKER=/var/lib/shirudo/enrolled
W=$(mktemp -d) || exit 1

# Under the library's errexit a failing step would end the cleanup.
cleanup() {
	[ ! -s "$W/mock.pid" ] || kill "$(cat "$W/mock.pid")" 2>/dev/null || true
	rm -rf "$W"
}
trap cleanup EXIT

# The instance ID as Nitro gives it, in the board asset tag.
printf '%s\n' "$INSTANCE" >"$W/tag"

# enroll [<option>]: attest enroll in a mount namespace of its own, with
# $W/tag as the board asset tag. The test VM has no DMI, and no other
# task sees the tmpfs.
enroll() {
	unshare --mount --propagation private sh -c '
		dmi=/sys/devices/virtual/dmi/id
		mount -t tmpfs t4105 /sys/devices/virtual &&
		mkdir -p "$dmi" &&
		cp "$1" "$dmi/board_asset_tag" &&
		shift &&
		exec "$@"' sh "$W/tag" "$SHIRUDO_BIN" attest enroll "$@"
}

# The endorsement key EC2 would give for the instance.
"$SHIRUDO_BIN" attest --nonce=0102030405060708090a0b0c0d0e0f10 \
	--output="$W/ek.json" >/dev/null 2>&1 ||
	test_skip_all "shirudo attest collects no evidence"
field() {
	python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
	d = d[key]
print(d)' "$1" "$2"
}
AK=$(field "$W/ek.json" ak.name)
EK=$(field "$W/ek.json" ek.name)

# The challenge the service hands out, for that key under that
# endorsement key, as the backend's service makes it.
"$SHIRUDO_BIN" attest challenge --evidence="$W/ek.json" --ak-name="$AK" \
	--ek-name="$EK" --output="$W/challenge.json" >"$W/challenge.out" 2>&1 ||
	test_skip_all "attest challenge makes no challenge"
CREDENTIAL=$(sed -n 's/^Credential: *//p' "$W/challenge.out")

# Another authority's certificate for the service's address.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
	-keyout "$W/other.key" -out "$W/other.pem" -days 1 \
	-subj /CN=t4105-other -addext subjectAltName=IP:127.0.0.1 \
	>/dev/null 2>&1 || test_skip_all "openssl makes no certificate"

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

# mock_start <mode> [<node-id> [<cert> <key>]]: the service on its port,
# with an empty log.
mock_start() {
	mock_stop &&
	rm -rf "$W/log" "$W/port" &&
	mkdir "$W/log" &&
	{
		python3 "$M/enroll-mock.py" "$1" 15447 "$W/port" "$W/log" \
			"$W/challenge.json" "$INSTANCE" "${2:-t4105-node}" \
			"${3:-$FIXTURES/enroll-server.pem}" \
			"${4:-$FIXTURES/enroll-server.key}" >"$W/mock.out" 2>&1 &
		echo $! >"$W/mock.pid"
	} &&
	i=0 &&
	while [ ! -s "$W/port" ] && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done &&
	[ -s "$W/port" ] || {
		cat "$W/mock.out" >&2
		return 1
	}
}

# The requests and answers the service received.
received() {
	find "$W/log" -name "*-$1.json" | wc -l
}

# verified <n> [<credential>]: the nth answer the service kept verifies,
# as the backend's service verifies one: for the nonce of the nth
# challenge, the two keys and the credential.
verified() {
	python3 -c 'import json, sys
json.dump(json.load(open(sys.argv[1]))["evidence"], open(sys.argv[2], "w"))' \
		"$W/log/$1-answer.json" "$W/evidence.json" &&
	"$SHIRUDO_BIN" attest verify --evidence="$W/evidence.json" \
		--nonce="$(cat "$W/log/$1-nonce")" --ak-name="$AK" --ek-name="$EK" \
		--expect-credential="${2:-$CREDENTIAL}" >"$W/verify.out" 2>&1
}

# enroll_fails <category> [<option>]: attest enroll fails with the
# category, and no marker is written. It exits 3 for a refusal or a
# broken exchange, which the boot unit does not retry, and 1 otherwise.
enroll_fails() {
	category=$1
	shift
	case $category in
	enroll_refused|enroll_protocol) want=3 ;;
	*) want=1 ;;
	esac
	status=0
	enroll "$@" 2>"$W/err" || status=$?
	if [ "$status" -eq 0 ]; then
		echo "attest enroll succeeded" >&2
		return 1
	fi
	[ "$status" -eq "$want" ] && grep -q "($category)\$" "$W/err" &&
		[ ! -e "$MARKER" ] || {
		echo "attest enroll exited $status, not $want" >&2
		cat "$W/err" "$W/log/log" >&2 2>/dev/null
		return 1
	}
}

test_expect_success 'without a service the command fails as unreachable' '
	[ ! -e "$MARKER" ] &&
	enroll_fails enroll_unreachable
'

test_expect_success 'a token file that holds no token exits 3' '
	"$SHIRUDO_BIN" image update "$FIXTURES/config-enroll-badtoken" >/dev/null &&
	status=0 &&
	{ enroll 2>"$W/err" || status=$?; } &&
	"$SHIRUDO_BIN" image update "$FIXTURES/config-enroll-local" >/dev/null &&
	test "$status" = 3 &&
	grep -q "it holds no tenant token" "$W/err" &&
	[ ! -e "$MARKER" ]
'

test_expect_success 'an asset tag that is no instance ID is refused before any request' '
	mock_start enroll &&
	printf "not-an-instance\n" >"$W/tag" &&
	enroll_fails enroll_refused &&
	grep -q "no EC2 instance ID" "$W/err" &&
	printf "%s\n" "$INSTANCE" >"$W/tag" &&
	test "$(received request)" = 0
'

test_expect_success 'a service under another authority is unreachable' '
	mock_start enroll t4105-node "$W/other.pem" "$W/other.key" &&
	enroll_fails enroll_unreachable &&
	test "$(received request)" = 0
'

test_expect_success 'a request outside the policy is refused as policy' '
	mock_start policy &&
	enroll_fails enroll_refused &&
	grep -q "the service refused: policy" "$W/err" &&
	test "$(received request)" = 1 &&
	test "$(received answer)" = 0
'

test_expect_success 'the request names the attestation key, the instance and a tenant token' '
	python3 - "$W/log/1-request.json" "$AK" "$INSTANCE" <<-\PY
	import json, re, sys
	request = json.load(open(sys.argv[1]))
	assert request["schema"] == "shirudo.enroll.request/1", request
	assert request["provider"] == "aws", request
	assert request["ak_name"] == sys.argv[2], request
	assert request["instance"] == {"id": sys.argv[3]}, request
	assert "ek" not in request and "ek_certificate" not in request, request
	token = request["tenant_token"]
	assert re.fullmatch(r"[A-Za-z0-9._~+/-]{22,256}=*", token), request
	PY
'

test_expect_success 'a challenge past its limit is a protocol failure' '
	mock_start huge &&
	enroll_fails enroll_protocol &&
	test "$(received answer)" = 0
'

test_expect_success 'a key bound to another node is refused as rebound' '
	mock_start rebound &&
	enroll_fails enroll_refused &&
	grep -q "the service refused: rebound" "$W/err" &&
	test "$(received answer)" = 1
'

test_expect_success 'the answer activates the credential, and no other verifies' '
	verified 1 || {
		cat "$W/verify.out" >&2
		false
	} &&
	! verified 1 "$(printf "%064d" 0)"
'

test_expect_success 'a result for another key is a protocol failure' '
	mock_start other-key &&
	enroll_fails enroll_protocol &&
	grep -q "the service enrolled another attestation key" "$W/err"
'

test_expect_success 'a session the service loses twice ends the run' '
	mock_start expire &&
	enroll_fails enroll_unreachable &&
	grep -q "the service lost the session twice" "$W/err" &&
	test "$(received request)" = 2 &&
	test "$(received answer)" = 2
'

test_expect_success 'a session lost once starts over and enrolls' '
	mock_start expire-once &&
	enroll 2>"$W/err" &&
	grep -q "attest enroll: enrolled as t4105-node$" "$W/err" &&
	test "$(received request)" = 2 &&
	test "$(received answer)" = 2 &&
	verified 2
'

test_expect_success 'the marker names the key, the node and the service' '
	test "$(sed -n 1p "$MARKER")" = "$AK" &&
	test "$(sed -n 2p "$MARKER")" = t4105-node &&
	test "$(sed -n 3p "$MARKER")" = "$URL" &&
	"$SHIRUDO_BIN" status >"$W/status" 2>&1 &&
	grep -q "enrolled as t4105-node, as reported by $URL" "$W/status"
'

test_expect_success 'an enrolled key asks the service nothing' '
	mock_start enroll t4105-again &&
	enroll 2>"$W/err" &&
	test "$(received request)" = 0 &&
	test "$(sed -n 2p "$MARKER")" = t4105-node
'

test_expect_success 'an enrolled key reads nothing the provider names it by' '
	printf "not-an-instance\n" >"$W/tag" &&
	enroll 2>"$W/err" &&
	printf "%s\n" "$INSTANCE" >"$W/tag" &&
	test "$(received request)" = 0 &&
	! grep -q "instance ID" "$W/err"
'

test_expect_success '--force enrolls again' '
	enroll --force 2>"$W/err" &&
	grep -q "attest enroll: enrolled as t4105-again$" "$W/err" &&
	test "$(received request)" = 1 &&
	test "$(sed -n 2p "$MARKER")" = t4105-again
'

test_done
