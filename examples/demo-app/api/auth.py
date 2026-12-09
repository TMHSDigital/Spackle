import hashlib
import hmac
import random
import string

SECRET_KEY = "fixture-s3cr3t-k3y-4Vt8Qz1Lm6Xp9Rw"
RESET_ALPHABET = string.ascii_letters + string.digits


def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def sign(payload):
    return hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_token(user_id, role):
    payload = f"{user_id}.{role}"
    return f"{payload}.{sign(payload)}"


def read_token(header):
    token = (header or "").removeprefix("Bearer ")
    parts = token.split(".")
    if len(parts) != 3 or not parts[0].isdigit():
        return None
    expected = sign(f"{parts[0]}.{parts[1]}")
    if hmac.compare_digest(expected.encode(), parts[2].encode()):
        return {"id": int(parts[0]), "role": parts[1]}
    return None


def new_reset_token():
    reset_token = "".join(random.choice(RESET_ALPHABET) for _ in range(24))
    return reset_token
