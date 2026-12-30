"""Header names for a common log row. The identd and user fields are always there, even when one is a name."""
import unittest

from oalp_test_support import ROOT  # noqa: F401  (puts the repo root on sys.path)
from detect_log_format import detect_clf_header

HEADER = ["ip", "identd", "user", "time", "offset", "request", "status", "size"]


def row(identd="-", user="-", request="GET /a HTTP/1.1"):
    return ["127.0.0.1", identd, user, "[10/Oct/2000:13:55:36", "-0700]", request, "200", "2326"]


class DetectClfHeader(unittest.TestCase):
    def test_dashes(self):
        self.assertEqual(detect_clf_header(row()), HEADER)

    def test_identd_name(self):
        self.assertEqual(detect_clf_header(row(identd="frank")), HEADER)

    def test_user_name(self):
        self.assertEqual(detect_clf_header(row(user="frank")), HEADER)

    def test_patch_request(self):
        self.assertEqual(detect_clf_header(row(request="PATCH /a HTTP/1.1")), HEADER)

    def test_options_request(self):
        self.assertEqual(detect_clf_header(row(request="OPTIONS /a HTTP/1.1")), HEADER)


if __name__ == "__main__":
    unittest.main()
