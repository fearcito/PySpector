"""How to reach a repository's maintainers about a verified vulnerability (as JSSpector's online controller).

Only for repositories with peer-approved findings that are synchronized to Satori, so the maintainers can be told
privately how their software was built, shown vulnerable and fixed.  Sources, from most to least specific:

* GitHub private vulnerability reporting (``security_advisories``: ``enabled`` / ``disabled`` / ``unknown``);
* the effective security policy (``community/profile``: the repository's or the owner's ``.github`` SECURITY.md)
  and its text;
* tracked repository metadata in the checkout: ``SECURITY.md`` / ``security.txt``; ``pyproject.toml``, ``setup.cfg``
  and ``setup.py`` maintainer and author emails; ``CONTACT`` / ``MAINTAINERS`` / ``AUTHORS``; and lines of the root
  README / CONTRIBUTING that mention security or contact.  Vendored and build directories are ignored, since they
  name someone other than the repository owner;
* the owner's public GitHub email and the contact lines of the owner's profile README.

Each email keeps where it came from and a confidence (``security`` when a security source declared it, else
``general``).  Placeholder and no-reply addresses are dropped.  Nothing here contacts anyone: it records the
channels so a person can decide.

Python 3.9 compatible.
"""
from __future__ import annotations

import base64
import re
import subprocess
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

Contact = Tuple[str, str, str]          # (email, source, confidence)

EMAIL_RE = re.compile(r"(?<![A-Z0-9._%+-])([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63})(?![A-Z0-9._%+-])",
                      re.IGNORECASE)
MAX_CONTACTS = 20
_SECURITY_WORDS = ("security", "vulnerability", "vulnerabilities", "disclosure")
_GENERAL_WORDS = ("contact", "maintainer", "maintainers", "email")
_PROFILE_WORDS = ("connect", "contact", "email", "maintainer", "maintainers", "reach", "security")
VENDORED_DIRECTORIES = frozenset({
    "site-packages", "dist-packages", "node_modules", "bower_components", ".venv", "venv", "env", ".tox", ".nox",
    "vendor", "vendors", "third_party", "third-party", "_vendor", "deps", "dist", "build", "out", ".eggs",
})
_EXPLICIT_NAMES = frozenset({"contact", "contact.md", "maintainers", "maintainers.md", "authors", "authors.md",
                             "authors.txt"})


def usable_email(email: str) -> bool:
    folded = email.casefold()
    local = re.sub(r"[^a-z0-9]", "", folded.rsplit("@", 1)[0])
    return not (
        folded.endswith(("@users.noreply.github.com", "@example.com", "@example.org", "@example.net", "@localhost"))
        or ".invalid" in folded or "placeholder" in folded
        or local.startswith(("noreply", "donotreply", "youremail", "yourname"))
        or local in ("email", "user", "name", "you", "me", "test", "someone", "foo", "john", "johndoe", "jane")
        or folded.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")))


def emails_in(value: Any) -> Tuple[str, ...]:
    if isinstance(value, str):
        return tuple(m.group(1) for m in EMAIL_RE.finditer(value) if usable_email(m.group(1)))
    if isinstance(value, dict):
        return tuple(e for item in value.values() for e in emails_in(item))
    if isinstance(value, (list, tuple)):
        return tuple(e for item in value for e in emails_in(item))
    return ()


def merge(contacts: Iterable[Contact]) -> Tuple[Contact, ...]:
    """Deduplicate (case-insensitively), keep every source and let a security source win; security first."""
    merged: Dict[str, Tuple[str, List[str], str]] = {}
    for email, source, confidence in contacts:
        key = email.casefold()
        if key not in merged:
            merged[key] = (email, [source], confidence)
            continue
        display, sources, old = merged[key]
        if source not in sources:
            sources.append(source)
        merged[key] = (display, sources, "security" if "security" in (old, confidence) else "general")
    ranked = sorted(merged.values(), key=lambda item: (item[2] != "security", item[0].casefold()))
    return tuple((email, ", ".join(sources)[:80], confidence) for email, sources, confidence in ranked[:MAX_CONTACTS])


def _read(path: Path, limit: int) -> Optional[str]:
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _tracked(checkout: Path) -> List[Path]:
    try:
        listed = subprocess.run(["git", "-C", str(checkout), "ls-files", "-z"], capture_output=True, check=False,
                                timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if listed.returncode:
        return []
    paths = [Path(raw.decode("utf-8", errors="surrogateescape")) for raw in (listed.stdout or b"").split(b"\0")
             if raw]
    return [p for p in paths if not any(part.casefold() in VENDORED_DIRECTORIES for part in p.parts[:-1])]


def _lines_with_context(text: str, source: str, words: Sequence[str], *, need_words: bool) -> List[Contact]:
    out: List[Contact] = []
    heading = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip()
        found = emails_in(line)
        if not found:
            continue
        context = ("%s %s" % (heading, line)).casefold()
        if any(w in context for w in _SECURITY_WORDS):
            confidence = "security"
        elif not need_words or any(w in context for w in words):
            confidence = "general"
        else:
            continue
        out.extend((e, source if not heading else "%s: %s" % (source, heading[:40]), confidence) for e in found)
    return out


_PY_FIELDS = re.compile(r"^\s*(author_email|maintainer_email)\s*[=:]\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_SETUP_PY = re.compile(r"\b(author_email|maintainer_email)\s*=\s*(['\"])(.+?)\2")


def contacts_from_checkout(checkout: Path) -> Tuple[Contact, ...]:
    """Declared contacts in tracked, bounded text metadata of the checkout."""
    paths = _tracked(checkout)
    contacts: List[Contact] = []
    security = sorted((p for p in paths if p.name.casefold() in ("security.md", "security.txt", "security.rst")),
                      key=lambda p: (p.name.casefold() != "security.txt", len(p.parts), str(p).casefold()))
    for rel in security[:20]:
        text = _read(checkout / rel, 256 * 1024)
        if text:
            contacts.extend((e, str(rel), "security") for e in emails_in(text))
    packaging = sorted((p for p in paths if p.name in ("pyproject.toml", "setup.cfg", "setup.py") and len(p.parts) <= 2),
                       key=lambda p: (len(p.parts), str(p)))
    for rel in packaging[:10]:
        text = _read(checkout / rel, 256 * 1024)
        if not text:
            continue
        if rel.name == "pyproject.toml":
            # [project] authors / maintainers = [{name = "...", email = "..."}] (and Poetry's "Name <email>")
            for match in re.finditer(r"^\s*(authors|maintainers)\s*=\s*\[(.*?)\]", text, re.MULTILINE | re.DOTALL):
                contacts.extend((e, "%s: %s" % (rel, match.group(1)), "general") for e in emails_in(match.group(2)))
        else:
            pattern = _SETUP_PY if rel.name == "setup.py" else _PY_FIELDS
            for match in pattern.finditer(text):
                contacts.extend((e, "%s: %s" % (rel, match.group(1)), "general") for e in emails_in(match.group(0)))
    for rel in sorted(paths, key=lambda p: (len(p.parts), str(p).casefold())):
        if len(rel.parts) > 3 or rel.name.casefold() not in _EXPLICIT_NAMES:
            continue
        text = _read(checkout / rel, 128 * 1024)
        if text:
            contacts.extend((e, str(rel), "general") for e in emails_in(text))
    # only root documentation: nested READMEs belong to examples and embedded components
    docs = sorted((p for p in paths if len(p.parts) == 1 and p.name.casefold().startswith(("readme", "contributing"))),
                  key=lambda p: str(p).casefold())
    for rel in docs[:10]:
        text = _read(checkout / rel, 256 * 1024)
        if text:
            contacts.extend(_lines_with_context(text, str(rel), _GENERAL_WORDS, need_words=True))
    return merge(contacts)


def contacts_from_profile(content: str) -> Tuple[Contact, ...]:
    """Explicitly presented contacts of a GitHub owner profile README."""
    return merge(_lines_with_context(content, "GitHub owner profile README", _PROFILE_WORDS, need_words=True))


# --------------------------------------------------------------------------------------------- GitHub lookups

def _get(client: Any, path: str) -> Tuple[int, Any]:
    """``(status, payload)``; status 0 when GitHub did not answer."""
    from pyspector.online.github import GitHubError

    try:
        return 200, client.get_json(path)
    except GitHubError as err:
        return int(err.status or 0), None
    except OSError:
        return 0, None


def has_pvr(client: Any, repository: str) -> Optional[bool]:
    status, payload = _get(client, "/repos/%s/private-vulnerability-reporting" % repository)
    if status == 200:
        return bool((payload or {}).get("enabled")) if isinstance(payload, dict) else None
    return False if status in (403, 404, 451) else None


def security_policy(client: Any, repository: str) -> Tuple[Optional[str], Optional[str]]:
    """``(html_url, text)`` of the effective SECURITY.md (the repository's or the owner's ``.github``)."""
    status, payload = _get(client, "/repos/%s/community/profile" % repository)
    if status != 200 or not isinstance(payload, dict):
        return None, None
    files = payload.get("files")
    security = files.get("security") if isinstance(files, dict) else None
    if not isinstance(security, dict) or not isinstance(security.get("html_url"), str):
        return None, None
    owner, _, name = repository.partition("/")
    url = security["html_url"]
    parsed = urllib.parse.urlparse(url)
    parts = [p for p in parsed.path.split("/") if p]
    if (parsed.scheme != "https" or parsed.hostname != "github.com" or len(parts) < 3
            or parts[0].casefold() != owner.casefold() or parts[1].casefold() not in (name.casefold(), ".github")):
        return None, None
    text = None
    api = security.get("url")
    if isinstance(api, str) and api.startswith("https://api.github.com/repos/"):
        status, content = _get(client, api[len("https://api.github.com"):])
        if status == 200 and isinstance(content, dict) and isinstance(content.get("content"), str):
            try:
                text = base64.b64decode(content["content"]).decode("utf-8", errors="replace")[:256 * 1024]
            except (ValueError, TypeError):
                text = None
    return url, text


def public_owner_email(client: Any, repository: str) -> Optional[str]:
    owner = urllib.parse.quote(repository.split("/", 1)[0], safe="")
    if not owner:
        return None
    status, payload = _get(client, "/users/%s" % owner)
    if status == 200 and isinstance(payload, dict):
        found = emails_in(payload.get("email"))
        if found:
            return found[0]
        if payload.get("type") != "Organization":
            return None
    status, payload = _get(client, "/orgs/%s" % owner)
    if status == 200 and isinstance(payload, dict):
        found = emails_in(payload.get("email"))
        return found[0] if found else None
    return None


def owner_profile_readme(client: Any, repository: str) -> Optional[str]:
    owner = urllib.parse.quote(repository.split("/", 1)[0], safe="")
    status, payload = _get(client, "/repos/%s/%s/readme" % (owner, owner))
    if status != 200 or not isinstance(payload, dict) or not isinstance(payload.get("content"), str):
        return None
    try:
        text = base64.b64decode(payload["content"]).decode("utf-8", errors="replace")
    except (ValueError, TypeError):
        return None
    return text if len(text) <= 256 * 1024 else None


@dataclass
class RepositoryContacts:
    security_advisories: str = "unknown"          # GitHub private vulnerability reporting: enabled/disabled/unknown
    security_policy_url: Optional[str] = None
    emails: Tuple[Contact, ...] = ()
    errors: List[str] = field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return self.security_advisories == "enabled" or bool(self.emails)

    def email_dicts(self) -> List[Dict[str, str]]:
        return [{"email": e, "source": s, "confidence": c} for e, s, c in self.emails]

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"security_advisories": self.security_advisories, "reachable": self.reachable,
                               "contact_emails": self.email_dicts()}
        if self.security_policy_url:
            out["security_policy_url"] = self.security_policy_url
        return out


def repository_contacts(repository: str, checkout: Optional[Path], client: Any = None) -> RepositoryContacts:
    """Every channel to reach ``repository``'s maintainers (GitHub lookups only when ``client`` is given)."""
    found = RepositoryContacts()
    contacts: List[Contact] = list(contacts_from_checkout(checkout)) if checkout is not None else []
    if client is not None:
        pvr = has_pvr(client, repository)
        found.security_advisories = "enabled" if pvr is True else "disabled" if pvr is False else "unknown"
        url, text = security_policy(client, repository)
        found.security_policy_url = url
        if text:
            contacts.extend((e, "effective SECURITY.md", "security") for e in emails_in(text))
        email = public_owner_email(client, repository)
        if email:
            contacts.append((email, "GitHub owner/org public email", "general"))
        profile = owner_profile_readme(client, repository)
        if profile:
            contacts.extend(contacts_from_profile(profile))
    found.emails = merge(contacts)
    return found


__all__ = ["RepositoryContacts", "contacts_from_checkout", "contacts_from_profile", "emails_in", "merge",
           "repository_contacts", "usable_email"]
