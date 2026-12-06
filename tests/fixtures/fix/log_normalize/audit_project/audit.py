"""An audit module with five logging shapes that write request data into records."""
import io
import logging

STREAM = io.StringIO()
_handler = logging.StreamHandler(STREAM)
_handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))
log = logging.getLogger("audit")
log.handlers[:] = [_handler]
log.setLevel(logging.DEBUG)
log.propagate = False


def login(user, attempt):
    log.info("login attempt %d for user %s", attempt, user)


def search(query):
    log.warning("search query: " + query)


def upload(name, size, ip):
    log.error(f"upload {name} ({len(name)} chars, {size} bytes) from {ip}")


def rename(old, new):
    log.info("renamed %s -> %s" % (old, new))


def note(text, exc=None):
    log.debug("note: {}".format(text), exc_info=exc, extra={"origin": "web"})
