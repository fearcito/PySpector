"""The module name comes straight from the caller and there is no registry: the contract is unknown."""
import importlib


def load(name):
    return importlib.import_module(name)  # sink
