"""The project's own checks (run via unittest in tests; deliberately not named test_*.py)."""
import unittest

import app


class PingTests(unittest.TestCase):
    def test_lookup_keeps_working(self):
        self.assertEqual(app.lookup("alice"), "record-for alice")


if __name__ == "__main__":
    unittest.main()
