Fixture projects for `tests/unit/test_fix_operator_format_values.py`.  Each project is copied to a temp directory;
`EXPECT.json` lists every sink with the expected outcome (`fixed` + strings the diff must contain, or `refused` +
the reason).  Sinks are processed in order against the progressively fixed tree.
