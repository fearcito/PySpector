from flask import request


def register_routes(app):
    @app.route("/dyn/<name>")
    def dyn(name):
        return name + request.args.get("suffix", "")
