"""Jinja2 setup with and without autoescape."""
from flask import render_template_string, request
from jinja2 import Environment, FileSystemLoader

env = Environment(loader=FileSystemLoader("templates"), trim_blocks=True)
safe_env = Environment(loader=FileSystemLoader("templates"), autoescape=True)


def page():
    return render_template_string("<p>{{ comment|safe }}</p>", comment=request.args["comment"])
