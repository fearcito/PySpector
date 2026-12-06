"""Reads settings documents with the default (unsafe) YAML loader."""
import yaml


def read_settings(text):
    return yaml.load(text, Loader=yaml.Loader)  # sink
