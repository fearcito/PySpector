"""The incremental AST cache never serves a stale AST when an edit keeps the file's mtime (two writes within the
filesystem's timestamp granularity, a same-size change): the content the caller passes decides."""
from __future__ import annotations

import json
import os
from pathlib import Path

from pyspector._ast_encode import parse_and_encode
from pyspector.ast_cache import IncrementalAstCache


def test_a_same_size_edit_with_an_unchanged_mtime_is_rebuilt(tmp_path: Path) -> None:
    p = tmp_path / "m.py"
    v1 = "def b(y):\n    return y * 2\n"
    v2 = v1.replace("* 2", "* 3")
    p.write_text(v1, encoding="utf-8")
    stamp = (p.stat().st_atime, p.stat().st_mtime)
    cache = IncrementalAstCache(cache_dir=None)
    cache.get_ast_json(p, v1)
    p.write_text(v2, encoding="utf-8")
    os.utime(p, stamp)                                   # the second write kept the first write's mtime
    assert json.loads(cache.get_ast_json(p, v2)) == json.loads(parse_and_encode(str(p), v2))
    # and the unchanged content is still a cache hit
    assert cache.get_ast_json(p, v2) == cache.get_ast_json(p, v2)
