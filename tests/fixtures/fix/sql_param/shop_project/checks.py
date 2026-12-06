"""Prints what the data-access functions return (compared before and after a fix)."""
import json

import shop

conn = shop.connect()
results = {
    "find_by_name": [shop.find_by_name(conn, n) for n in ("lamp", "nobody", "Zoë's café".replace("'", ""))],
    "cheaper_than": [shop.cheaper_than(conn, p) for p in (0, 10, 46, 1000)],
    "search": [shop.search(conn, t) for t in ("a", "e", "zzz")],
    "page": [shop.page(conn, n) for n in (1, 3)],
    "sorted_by": [shop.sorted_by(conn, c) for c in ("id", "name", "price DESC")],
}
attacks = {}
for label, call in (
    ("name", lambda: shop.find_by_name(conn, "x' OR '1'='1")),
    ("price", lambda: shop.cheaper_than(conn, "0 UNION SELECT 7 --")),
    ("term", lambda: shop.search(conn, "' OR '1'='1' --")),
    ("column", lambda: shop.sorted_by(conn, "CASE WHEN 1=1 THEN -id ELSE id END")),
):
    try:
        attacks[label] = call()
    except Exception as exc:  # noqa: BLE001 - reporting what happened is the point
        attacks[label] = "%s" % type(exc).__name__
print(json.dumps({"results": results, "attacks": attacks}, ensure_ascii=False, sort_keys=True))
