"""``CliRunner`` with click 8.2 semantics on every supported click (Python 3.9 resolves click 8.1).

click 8.2+ always captures stderr separately (``result.stderr``) while ``result.output`` holds everything the
command printed.  click 8.1 mixes stderr into ``output`` unless ``mix_stderr=False``, and then ``output`` holds
stdout only.  The tests rely on the 8.2 behaviour, so on 8.1 the result's ``output`` is stdout + stderr.
"""
from __future__ import annotations

from typing import Any

from click.testing import CliRunner as _ClickRunner


class _Result:
    def __init__(self, result: Any) -> None:
        self._result = result

    def __getattr__(self, name: str) -> Any:
        return getattr(self._result, name)

    @property
    def output(self) -> str:
        return self._result.stdout + self._result.stderr


class CliRunner(_ClickRunner):
    def __init__(self, **kwargs: Any) -> None:
        try:
            super().__init__(mix_stderr=False, **kwargs)
            self._wrap = True
        except TypeError:                       # click 8.2+: no mix_stderr, already the wanted behaviour
            super().__init__(**kwargs)
            self._wrap = False

    def invoke(self, *args: Any, **kwargs: Any) -> Any:
        result = super().invoke(*args, **kwargs)
        return _Result(result) if self._wrap else result
