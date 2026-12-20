import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import convert

SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,40}\.png$")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/convert":
            self.send_error(404)
            return
        q = parse_qs(url.query)
        name = q.get("name", [""])[0]
        fmt = q.get("format", ["jpg"])[0]
        if not SAFE_NAME.match(name):
            self.send_error(400, "bad file name")
            return
        out = convert.to_format(name, fmt)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"output": out}).encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
