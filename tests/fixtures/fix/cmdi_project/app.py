"""Tiny vulnerable utility used by the fix-engine and proof-sandwich tests (no web framework needed)."""
import os
import subprocess


def ping(host):
    """Legitimate use: ping('localhost') prints a banner and returns the exit status."""
    return os.system(f"echo pinging {host}")


def lookup(name):
    out = subprocess.check_output("echo record-for " + name, shell=True, text=True)
    return out.strip()
