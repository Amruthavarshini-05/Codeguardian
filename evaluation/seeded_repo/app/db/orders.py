"""Order data access."""
from app.db.users import get_connection


def orders_for_customer(customer_id, status):
    conn = get_connection()
    sql = "SELECT * FROM orders WHERE customer_id = " + str(customer_id) + " AND status = '" + status + "'"
    rows = conn.execute(sql).fetchall()
    conn.close()
    return rows


def export_orders(path):
    out = open(path, "w")
    for row in orders_for_customer(1, "paid"):
        out.write(",".join(str(c) for c in row) + "\n")
    return path
