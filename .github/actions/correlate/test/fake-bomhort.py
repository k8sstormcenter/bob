#!/usr/bin/env python3
"""Stands in for the four BOMHort calls the action makes; state is the directory given as argv[2]."""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PORT, STATE = int(sys.argv[1]), sys.argv[2]
TOKEN = "test-token"
SBOM_ID = "6f2b525a-fbde-5b43-aa92-ac06a3f7220d"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorised(self):
        return self.headers.get("Authorization") == "Bearer " + TOKEN or self.headers.get("X-API-Key") == TOKEN

    def do_GET(self):
        u = urlparse(self.path)
        if not self.authorised():
            return self.reply(401, {"error": "unauthorized"})
        if u.path == "/api/v1/sboms":
            digest = parse_qs(u.query).get("digest", [""])[0]
            known = open(os.path.join(STATE, "digest")).read().strip()
            rows = [{"sbom_id": "00000000-0000-0000-0000-000000000000", "ingested_at": "2026-01-01T00:00:00Z"},
                    {"sbom_id": SBOM_ID, "ingested_at": "2026-12-01T00:00:00Z"}] if digest == known else []
            return self.reply(200, {"data": rows, "total": len(rows), "page": 1, "page_size": 500})
        if u.path == "/api/v1/sboms/%s/download" % SBOM_ID:
            return self.reply(200, open(os.path.join(STATE, "sbom.json"), "rb").read())
        if u.path == "/api/v1/sboms/%s/vulnerabilities" % SBOM_ID:
            return self.reply(200, open(os.path.join(STATE, "findings.json"), "rb").read())
        return self.reply(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if not self.authorised():
            return self.reply(403, {"error": "forbidden"})
        name = self.headers.get("X-Filename", "")
        if u.path != "/api/v1/sboms/upload" or not name.endswith(".openvex.json") or parse_qs(u.query).get("sbom_id") != [SBOM_ID]:
            return self.reply(400, {"error": "bad upload"})
        with open(os.path.join(STATE, "uploaded.openvex.json"), "wb") as f:
            f.write(body)
        return self.reply(202, {"status": "pending", "job_type": "vex"})


HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
