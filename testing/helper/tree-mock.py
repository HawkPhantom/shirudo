#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Tree service for the tests of shirudo bpm tree sync.

usage: tree-mock.py <mode> <port> <port-file> <log-dir> <tree-id>
                    <endpoint> <reference> <cert.pem> <key.pem>

Answers the query a node sends a tree service, a POST of /v1/tree, over
HTTPS on 127.0.0.1:<port>, writes <port-file> once bound and serves
until killed. It assigns every node that asks, with any tenant token,
the tree <tree-id> at <reference> of the repository <endpoint>.

It runs no shirudo command: on a target every one waits for the config
operation lock, which bpm tree sync holds while it waits for this
service. The test reads the queries it kept afterwards.

  assign       assigns the tree
  unassigned   assigns no tree
  malformed    assigns the tree without its reference
  unavailable  answers every query with status 503
  huge         sends an assignment past the 4 KiB the target reads
  silent       sends the first query no answer and keeps its connection
               until the node closes it, then assigns the tree

In <log-dir> it keeps the nth query as <n>-query.json and a line per
query in log.
"""

import http.server
import json
import os
import pathlib
import re
import ssl
import sys


MODES = {"assign", "unassigned", "malformed", "unavailable", "huge",
         "silent"}
QUERY_SCHEMA = "shirudo.tree.query/1"
ASSIGNMENT_SCHEMA = "shirudo.tree.assignment/1"
# A query is 512 bytes at most.
BODY_MAX = 1024
HUGE = 5 * 1024
# A node gives a query 30 seconds.
HOLD = 120
# A SHA-256 TPM name.
NAME = re.compile(r"000b[0-9a-f]{64}\Z")

if len(sys.argv) != 10 or sys.argv[1] not in MODES:
    sys.exit(__doc__.split("\n\n")[1])
(mode, port, port_file, log_dir, tree_id, endpoint, reference,
 cert, key) = sys.argv[1:]
log = pathlib.Path(log_dir)
queries = 0


def note(line):
    with open(log / "log", "a") as f:
        f.write(line + "\n")


def assignment(raw):
    global queries
    queries += 1
    (log / f"{queries}-query.json").write_bytes(raw)
    try:
        query = json.loads(raw)
    except ValueError:
        query = None
    if (not isinstance(query, dict) or
            query.get("schema") != QUERY_SCHEMA or
            not isinstance(query.get("ak_name"), str) or
            not NAME.match(query["ak_name"]) or
            not isinstance(query.get("tenant_token"), str)):
        return 400, b"malformed query"
    if mode == "unavailable":
        return 503, b"unavailable"
    if mode == "silent" and queries == 1:
        return None, None
    if mode == "unassigned":
        return 200, {"schema": ASSIGNMENT_SCHEMA, "status": "unassigned"}
    reply = {"schema": ASSIGNMENT_SCHEMA, "status": "assigned",
             "tree_id": tree_id, "endpoint": endpoint,
             "reference": reference}
    if mode == "malformed":
        del reply["reference"]
    if mode == "huge":
        reply["padding"] = "x" * HUGE
    return 200, reply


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
            # The node hung up before reading the answer; the test checks
            # what the node did, not that it read this.
            pass

    def hold(self):
        """Keep the connection, without an answer, until the node closes it."""
        self.close_connection = True
        self.connection.settimeout(HOLD)
        try:
            while self.connection.recv(1):
                pass
        except OSError:
            # The node reset the connection or the hold ran out: either
            # way its request got no answer, which is what the test wants.
            pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > BODY_MAX:
            status, body = 413, b"too large"
        else:
            raw = self.rfile.read(length)
            if self.path == "/v1/tree":
                status, body = assignment(raw)
            else:
                status, body = 404, b"no such route"
        if status is None:
            note(f"POST {self.path}: no answer")
            self.hold()
            return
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
