"""A path joined onto a literal directory with an unrelated parameter."""
import os

ARCHIVE = "archive"


def read_document(name):
    with open(os.path.join(ARCHIVE, "..", "shared", name)) as handle:  # sink
        return handle.read()
