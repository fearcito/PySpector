#!/usr/bin/env python
import os
import sys

# executed only if the file is run; discovery must never run it
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "executed.marker"), "w").write("manage")


def main():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "proj.settings")
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
