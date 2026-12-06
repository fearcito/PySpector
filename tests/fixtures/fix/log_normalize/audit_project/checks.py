"""Calls every audit function with benign and forged values and prints the captured log stream."""
import json

import audit


def capture(fn, *args):
    audit.STREAM.seek(0)
    audit.STREAM.truncate()
    fn(*args)
    return audit.STREAM.getvalue()


FORGE = "alice\nINFO:audit:forged record"
out = {
    "benign": [
        capture(audit.login, "alice", 1), capture(audit.search, "100% sure ñ 日本"),
        capture(audit.upload, "a b.txt", 12, "10.0.0.1"), capture(audit.rename, "old", "new"),
        capture(audit.note, "hello world"),
    ],
    "forged": [
        capture(audit.login, FORGE, 2), capture(audit.search, FORGE), capture(audit.upload, FORGE, 1, "ip"),
        capture(audit.rename, FORGE, "x"), capture(audit.note, FORGE),
    ],
}
print(json.dumps(out, ensure_ascii=False, sort_keys=True))
