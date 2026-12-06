from flask import Blueprint

from .audit import audit_bp

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")
admin_bp.register_blueprint(audit_bp, url_prefix="/audit")


@admin_bp.route("/status")
def status():
    return "up"
