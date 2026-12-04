#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Enrollment service for the tests of shirudo attest enroll.

usage: enroll-mock.py <mode> <port> <port-file> <log-dir> <challenge.json>
                      <instance> <node-id> <cert.pem> <key.pem>

Speaks the protocol of Documentation/reference/formats/enroll.rst over
HTTPS on 127.0.0.1:<port> for the aws provider, writes <port-file> once
bound and serves until killed. It admits the instance <instance> with
any tenant token or none and enrolls its key as <node-id>.

It runs no shirudo command: on a target every one waits for the config
operation lock, which attest enroll holds while it waits for this
service. So it hands out <challenge.json>, which the test made with
shirudo attest challenge, under a fresh nonce and session, and checks
only that an answer names the nonce and the attestation key of its
session. The test verifies the answers it kept with shirudo attest
verify afterwards.

  enroll       enrolls
  expire-once  refuses the first answer as expired, then enrolls
  expire       refuses every answer as expired
  policy       refuses every request by policy
  rebound      refuses an answer as rebound
  other-key    enrolls another attestation key
  huge         sends a challenge past the 19 KiB the target reads

In <log-dir> it keeps the nth request as <n>-request.json, the nth
answer as <n>-answer.json, the nonce of the nth challenge as <n>-nonce
and a line per exchange in log.
"""

import http.server
import json
import os
import pathlib
import re
import secrets
import ssl
import sys


MODES = {"enroll", "expire-once", "expire", "policy", "rebound",
         "other-key", "huge"}
REQUEST_SCHEMA = "shirudo.enroll.request/1"
CHALLENGE_SCHEMA = "shirudo.enroll.challenge/1"
ANSWER_SCHEMA = "shirudo.enroll.answer/1"
RESULT_SCHEMA = "shirudo.enroll.result/1"
# An answer: up to 8 MiB of evidence and the session around it.
BODY_MAX = 8 * 1024 * 1024 + 2048
HUGE = 20 * 1024
# A SHA-256 TPM name.
NAME = re.compile(r"000b[0-9a-f]{64}\Z")

if len(sys.argv) != 10 or sys.argv[1] not in MODES:
    sys.exit(__doc__.split("\n\n")[1])
(mode, port, port_file, log_dir, challenge_path, instance, node_id,
 cert, key) = sys.argv[1:]
log = pathlib.Path(log_dir)
challenge = json.loads(pathlib.Path(challenge_path).read_text())
challenge_ak = challenge.get("ak_name", "")
if not NAME.match(challenge_ak):
    sys.exit(f"enroll-mock: {challenge_path} names no attestation key")
# The nonce and the attestation key of each session handed out.
sessions = {}
requests = 0
answers = 0


def note(line):
    with open(log / "log", "a") as f:
        f.write(line + "\n")


def refused(status, reason, ak_name="", node=""):
    return status, {"schema": RESULT_SCHEMA, "status": "refused",
                    "reason": reason, "ak_name": ak_name, "node_id": node}


def document(raw):
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def enroll(raw):
    global requests
    requests += 1
    (log / f"{requests}-request.json").write_bytes(raw)
    request = document(raw)
    if (request is None or request.get("schema") != REQUEST_SCHEMA or
            request.get("provider") != "aws" or
            not isinstance(request.get("ak_name"), str) or
            not NAME.match(request["ak_name"]) or
            not isinstance(request.get("tenant_token", ""), str)):
        return 400, b"malformed request"
    ak_name = request["ak_name"]
    if (mode == "policy" or request.get("instance") != {"id": instance} or
            ak_name != challenge_ak):
        return refused(403, "policy", ak_name)
    nonce = secrets.token_hex(32)
    session = secrets.token_hex(32)
    (log / f"{requests}-nonce").write_text(nonce)
    sessions[session] = (nonce, ak_name)
    reply = {"schema": CHALLENGE_SCHEMA, "nonce": nonce, "session": session,
             "challenge": challenge}
    if mode == "huge":
        reply["padding"] = "x" * HUGE
    return 200, reply


def answer(raw):
    global answers
    answers += 1
    (log / f"{answers}-answer.json").write_bytes(raw)
    doc = document(raw)
    if (doc is None or doc.get("schema") != ANSWER_SCHEMA or
            not isinstance(doc.get("evidence"), dict) or
            not isinstance(doc.get("session"), str)):
        return 400, b"malformed answer"
    held = sessions.pop(doc["session"], None)
    if (held is None or mode == "expire" or
            (mode == "expire-once" and answers == 1)):
        return refused(410, "expired")
    nonce, ak_name = held
    evidence = doc["evidence"]
    ak = evidence.get("ak")
    if (evidence.get("nonce") != nonce or not isinstance(ak, dict) or
            ak.get("name") != ak_name):
        return refused(403, "verify", ak_name, node_id)
    if mode == "rebound":
        return refused(409, "rebound", ak_name, node_id)
    if mode == "other-key":
        ak_name = "000b" + "0" * 64
    return 200, {"schema": RESULT_SCHEMA, "status": "enrolled",
                 "ak_name": ak_name, "node_id": node_id}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *_args):
        pass

    def reply(self, status, body):
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            # The client hung up before reading the reply; the test
            # checks what the client saw, not that it read this.
            pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > BODY_MAX:
            status, body = 413, b"too large"
        else:
            raw = self.rfile.read(length)
            if self.path == "/v1/enroll":
                status, body = enroll(raw)
            elif self.path == "/v1/enroll/answer":
                status, body = answer(raw)
            else:
                status, body = 404, b"no such route"
        note(f"POST {self.path}: {status}")
        self.reply(status, body)


class Server(http.server.HTTPServer):
    # A client that refuses the certificate ends its handshake here.
    def handle_error(self, request, client_address):
        note(f"connection: {sys.exc_info()[1]}")


server = Server(("127.0.0.1", int(port)), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
# Whole or not at all: the test polls for the file.
pathlib.Path(port_file + ".partial").write_text(f"{server.server_address[1]}\n")
os.replace(port_file + ".partial", port_file)
server.serve_forever()
