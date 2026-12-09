import html
import json
import os
import pickle
import secrets
import tempfile
import traceback
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer

import admin
import auth
import db
from respond import as_html, as_json, as_text, parse_query

HOST = "127.0.0.1"
NOTES_DIR = os.path.join(tempfile.gettempdir(), "lathboard-notes")
CONN = None


@dataclass
class Request:
    path: str
    params: dict
    body: bytes
    user: dict | None
    client_ip: str
    conn: object = None
    notes_dir: str = NOTES_DIR

    def json(self):
        return json.loads(self.body or b"{}")


def handle_login(req):
    creds = req.json()
    found = db.check_login(CONN, creds.get("username", ""), creds.get("password", ""))
    if found is None:
        return as_json(401, {"error": "bad credentials"})
    return as_json(200, {"token": auth.make_token(*found)})


def handle_reset(req):
    username = req.json().get("username", "")
    db.set_reset_token(CONN, username, auth.new_reset_token())
    return as_json(202, {"sent": True})


def handle_search(req):
    q = req.params.get("q", "")
    rows = db.search_notes(CONN, q)
    items = "".join(f"<li>{html.escape(title)}</li>" for _, title in rows)
    page = f"<html><body><h1>Results for {q}</h1><ul>{items}</ul></body></html>"
    return as_html(200, page)


def handle_notes(req):
    if req.user is None:
        return as_json(401, {"error": "sign in required"})
    rows = db.list_notes(CONN, req.user["id"], req.params.get("sort", "created"))
    return as_json(200, [{"id": i, "title": t} for i, t in rows])


def handle_shared(req):
    return as_json(200, [{"id": i, "title": t, "body": b} for i, t, b in db.shared_notes(CONN)])


def handle_note(req):
    if req.user is None:
        return as_json(401, {"error": "sign in required"})
    row = db.get_note(CONN, int(req.params.get("id", "0")))
    if row is None:
        return as_json(404, {"error": "note not found"})
    return as_json(200, {"id": row[0], "title": row[2], "body": row[3]})


def handle_add_note(req):
    if req.user is None:
        return as_json(401, {"error": "sign in required"})
    note = req.json()
    note_id = db.add_note(CONN, req.user["id"], note.get("title", ""), note.get("body", ""), note.get("shared"))
    return as_json(201, {"id": note_id})


def handle_file(req):
    name = req.params.get("name", "welcome.txt")
    with open(os.path.join(NOTES_DIR, name), "rb") as fh:
        return as_text(200, fh.read())


def handle_fetch(req):
    url = req.params.get("url", "")
    with urllib.request.urlopen(url, timeout=5) as resp:
        return as_text(200, resp.read(65536))


def handle_import(req):
    if req.user is None:
        return as_json(401, {"error": "sign in required"})
    notes = pickle.loads(req.body)
    ids = [db.add_note(CONN, req.user["id"], note["title"], note["body"]) for note in notes]
    return as_json(201, {"imported": ids})


INDEX = """<html><head><title>Lathboard notes</title></head><body>
<h1>Lathboard notes</h1>
<form action="/search"><input name="q" value="welcome"><button>Search</button></form>
<ul>
<li><a href="/search?q=welcome">Search shared notes</a></li>
<li><a href="/shared">Shared notes as JSON</a></li>
<li><a href="/note?id=1">Open note 1</a></li>
<li><a href="/file?name=welcome.txt">Download welcome.txt</a></li>
</ul>
</body></html>"""


def handle_index(req):
    return as_html(200, INDEX)


GET_ROUTES = {
    "/": handle_index,
    "/search": handle_search,
    "/notes": handle_notes,
    "/shared": handle_shared,
    "/note": handle_note,
    "/file": handle_file,
    "/fetch": handle_fetch,
    "/admin/diagnostics": admin.handle_diagnostics,
    "/admin/users": admin.handle_users,
}
POST_ROUTES = {
    "/login": handle_login,
    "/password-reset": handle_reset,
    "/notes": handle_add_note,
    "/import": handle_import,
    "/admin/backup": admin.handle_backup,
}


class Handler(BaseHTTPRequestHandler):
    def dispatch(self, routes, body=b""):
        path, params = parse_query(self.path)
        handler = routes.get(path)
        if handler is None:
            self.respond(404, "text/plain; charset=utf-8", b"not found")
            return
        try:
            user = auth.read_token(self.headers.get("Authorization"))
            req = Request(path, params, body, user, self.client_address[0], CONN, NOTES_DIR)
            status, ctype, payload = handler(req)
        except Exception:
            status, ctype, payload = 500, "text/plain; charset=utf-8", traceback.format_exc().encode()
        self.respond(status, ctype, payload)

    def respond(self, status, ctype, payload):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.dispatch(GET_ROUTES)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.dispatch(POST_ROUTES, self.rfile.read(length))


def seed_passwords():
    passwords = {}
    for username, _ in db.SEED_USERS:
        passwords[username] = os.environ.get(f"LATHBOARD_{username.upper()}_PASSWORD") or secrets.token_urlsafe(9)
    return passwords


def main():
    global CONN
    os.makedirs(NOTES_DIR, exist_ok=True)
    with open(os.path.join(NOTES_DIR, "welcome.txt"), "w", encoding="utf-8") as fh:
        fh.write("Welcome to Lathboard.\n")
    passwords = seed_passwords()
    CONN = db.connect()
    db.seed(CONN, passwords)
    for name, password in passwords.items():
        print(f"api: seeded user {name} with password {password}")
    port = int(os.environ.get("PORT", "8081"))
    print(f"api listening on http://{HOST}:{port}", flush=True)
    HTTPServer((HOST, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
