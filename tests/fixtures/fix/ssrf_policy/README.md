Source project for the `ssrf-destination-policy` operator tests.  It is copied into a temp directory by the tests
(the scanner excludes `tests/fixtures`); no file starts with `test_`.

* `webhook_project` - several outbound calls in one module (requests, urllib, http.client), non-ASCII text,
  comments, a multi-line call, a host-allowlist constant
