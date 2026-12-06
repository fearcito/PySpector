"""Fixture (fix operators): a logging filter that reads a structured (non-string) argument of the record.

``AuditFilter`` routes records by ``record.args[0].role``: converting the argument to a string (what the log
fix operator does to neutralise CR/LF) breaks the filter and therefore the request - the proof sandwich must
report ``regressed``.
"""
import logging

from flask import Flask, request

logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")


class Principal(str):
    """The user name plus structured data (a ``str`` subclass: it prints as the plain name)."""

    role = "member"


class AuditFilter(logging.Filter):
    def filter(self, record):
        principal = record.args[0]
        record.audit_role = principal.role
        return True


audit = logging.getLogger("audit")
audit.addFilter(AuditFilter())

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    principal = Principal(user)
    audit.info("login attempt for %s", principal)  # SINK-PRINCIPAL
    return "ok"
