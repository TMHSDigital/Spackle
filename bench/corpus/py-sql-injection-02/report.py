from db import conn
from profile import display_name


def login_history(user_id):
    name = display_name(user_id)
    if name is None:
        return []
    query = f"SELECT at FROM logins WHERE user_name = '{name}' ORDER BY at DESC"
    return [r[0] for r in conn().execute(query).fetchall()]
