Source projects for the `redirect-destination-policy` operator tests.  They are copied into temp directories by
the tests (the scanner excludes `tests/fixtures`); no file starts with `test_`.

* `flask_project`  - login/logout redirects (Flask) with a `next` target, a default, a host-allowlist constant
* `django_project` - Django views and a class-based view redirecting to a `next` target
