import json
from urllib.parse import parse_qs, urlparse


def parse_query(path):
    parsed = urlparse(path)
    return parsed.path, {k: v[0] for k, v in parse_qs(parsed.query).items()}


def as_json(status, payload):
    return status, "application/json", json.dumps(payload).encode()


def as_text(status, text):
    return status, "text/plain; charset=utf-8", text.encode() if isinstance(text, str) else text


def as_html(status, page):
    return status, "text/html; charset=utf-8", page.encode()
