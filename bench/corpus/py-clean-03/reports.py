import sqlite3

from columns import direction, sort_column

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.execute("CREATE TABLE orders (id INTEGER, customer TEXT, total_cents INTEGER, created_at TEXT)")


def orders(customer, sort="date", order="desc"):
    col = sort_column(sort)
    way = direction(order)
    sql = f"SELECT id, total_cents FROM orders WHERE customer = ? ORDER BY {col} {way}"
    return _db.execute(sql, (customer,)).fetchall()
