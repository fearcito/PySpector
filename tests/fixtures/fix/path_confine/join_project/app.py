"""A document store: reads a file below ``docs/`` by the name a caller gives."""
import os

DOCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs")


def read_document(name):
    with open(os.path.join(DOCS, name), encoding="utf-8") as handle:  # sink
        return handle.read()
