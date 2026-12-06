# Satori playbooks for PySpector

`satori/playbooks/code/python/pyspector_v3.yml` is the source of truth for the Satori playbook
`code/python/pyspector_v3.yml`. It lives here so it is reviewed, linted and tested (against a
simulated release server, `tests/unit/test_release_playbook.py`) together with the release pipeline,
and must be copied verbatim into the Satori playbooks repository path
`playbooks/code/python/pyspector_v3.yml` whenever it changes.

What the playbook does:

1. **install** - downloads
   `https://github.com/satoridev01/PySpector/releases/latest/download/pyspector-x86_64-unknown-linux-gnu.tar.gz`
   and its `.sha256` (HTTPS only, TLS >= 1.2), verifies the first checksum line with `sha256sum -c -`,
   extracts it and installs `pyspector` into `$HOME/.pyspector/bin`. No GitHub API call, no `jq`:
   the unversioned alias asset makes "latest" a plain redirect.
2. **test** - prints the version, picks the runtime (Docker when `docker info` works; the Satori job
   container or `/.dockerenv` means a disposable environment, so `PYSPECTOR_DISPOSABLE=1` and
   `--runtime local`; anywhere else it refuses with exit code 2) and runs
   `pyspector scan . -f json --verify strict --fix --allow-incomplete`. Timing events go to stderr
   (`PYSPECTOR_VERIFY_PROGRESS=1`), so stdout stays the JSON report.

Satori jobs only consume the stable corpus bundled in the binary; they never write to it.
Evolution runs from a trusted checkout. See `docs/online/RELEASE.md` for the release flow.
