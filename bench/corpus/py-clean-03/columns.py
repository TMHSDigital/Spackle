SORTABLE = {"date": "created_at", "total": "total_cents", "customer": "customer"}


def sort_column(requested):
    return SORTABLE.get(requested, "created_at")


def direction(requested):
    return "ASC" if requested == "asc" else "DESC"
