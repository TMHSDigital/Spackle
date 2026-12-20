from db import conn


def save_display_name(user_id, name):
    name = name.strip()[:64]
    conn().execute("UPDATE users SET display_name = ? WHERE id = ?", (name, user_id))
    conn().commit()


def display_name(user_id):
    row = conn().execute("SELECT display_name FROM users WHERE id = ?", (user_id,)).fetchone()
    return row[0] if row else None
