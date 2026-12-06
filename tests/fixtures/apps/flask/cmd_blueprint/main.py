"""Fixture: blueprints defined in a package and registered with url_prefix from another module."""
from flask import Flask

from blueprints.admin import admin_bp
from blueprints.tools import tools_bp

app = Flask(__name__)
app.register_blueprint(tools_bp, url_prefix="/api")
app.register_blueprint(admin_bp)


@app.route("/")
def index():
    return "ok"
