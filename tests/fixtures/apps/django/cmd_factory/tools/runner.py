"""Helper module: the sink lives here, the view only forwards the request value."""
import os


def run_echo(value):
    os.system("echo " + value)  # VULN:helper
    return "ok"
