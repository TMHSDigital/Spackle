import ipaddress
import os
import subprocess
import tempfile

import db
from respond import as_json, as_text

BACKUP_PATH = os.path.join(tempfile.gettempdir(), "lathboard-backup.tar.gz")


def is_internal(client_ip):
    addr = ipaddress.ip_address(client_ip)
    return addr.is_loopback or addr.is_private


def allowed(req):
    if is_internal(req.client_ip):
        return True
    return req.user is not None and req.user["role"] == "admin"


def handle_diagnostics(req):
    if not allowed(req):
        return as_json(403, {"error": "admins only"})
    host = req.params.get("host", "127.0.0.1")
    proc = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True, timeout=10)
    return as_text(200, proc.stdout + proc.stderr)


def handle_users(req):
    if not allowed(req):
        return as_json(403, {"error": "admins only"})
    row = db.find_user(req.conn, req.params.get("name", ""))
    if row is None:
        return as_json(404, {"error": "no such user"})
    return as_json(200, {"id": row[0], "username": row[1], "role": row[2]})


def handle_backup(req):
    if not allowed(req):
        return as_json(403, {"error": "admins only"})
    subprocess.run(["tar", "-czf", BACKUP_PATH, "-C", req.notes_dir, "."], check=True, timeout=30)
    return as_json(200, {"backup": BACKUP_PATH})
