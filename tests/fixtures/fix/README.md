Fixture projects for the `pyspector.fix` tests.  They are copied into temp directories by the tests (the
scanner excludes `tests/fixtures`) and none of the files starts with `test_`.

* `cmdi_project`      - a shell-injectable helper with a fixable `os.system` and `subprocess` call
* `unfixable_project` - a pipeline that needs a shell: the shell-free operator must refuse
