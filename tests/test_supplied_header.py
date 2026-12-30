"""Header names given with -w: one name, quoted names and plain comma names."""
import unittest

from oalp_test_support import ROOT  # noqa: F401  (puts the repo root on sys.path)
from detect_log_format import parse_supplied_header


class SuppliedHeader(unittest.TestCase):
    def names(self, supplied):
        return parse_supplied_header(supplied)["header_row"]

    def test_one_name(self):
        self.assertEqual(self.names("ip"), ["ip"])

    def test_quoted_names(self):
        self.assertEqual(self.names('"ip","user"'), ["ip", "user"])

    def test_comma_names(self):
        self.assertEqual(self.names("ip,user"), ["ip", "user"])

    def test_comma_space_names(self):
        self.assertEqual(self.names("ip, user"), ["ip", "user"])

    def test_space_names(self):
        self.assertEqual(self.names("ip user"), ["ip", "user"])


if __name__ == "__main__":
    unittest.main()
