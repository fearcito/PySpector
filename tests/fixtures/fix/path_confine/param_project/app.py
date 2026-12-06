"""The directory comes from the caller: there is no trustworthy base to confine to."""


def read_document(directory, name):
    with open(directory + "/" + name, encoding="utf-8") as handle:  # sink
        return handle.read()
