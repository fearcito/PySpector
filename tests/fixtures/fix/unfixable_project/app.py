"""A command that genuinely needs a shell: the fixer must refuse and leave it alone."""
import os


def count_lines(path):
    return os.system(f"cat {path} | wc -l")
