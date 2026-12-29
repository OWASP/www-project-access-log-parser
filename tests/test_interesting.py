"""What oalp.py writes to the .interesting file when -l (suspicious encoding) or -f (suspicious formatting) is used
together with -p (rules): the rows each option finds, and the same IDS matches as with -p alone."""
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from oalp_test_support import ROOT

# one rule in each file, so it is clear which check finds a row
DEFAULT_RULE = ("1", "default-hit")
CUSTOM_RULE = ("5000", "custom-hit")
UA = "Mozilla/5.0"
# (what is in the row, path, user agent). The path is read before the user agent.
LINES = [("nothing", "/index.html", UA),
         ("encoding", "/%252e%252e/a", UA),
         ("nothing", "/a", UA),
         ("default rule", "/default-hit", UA),
         ("custom rule", "/custom-hit", UA),
         ("nothing", "/b%20c", UA),
         ("encoding, default rule", "/%252e%252e/b", "default-hit"),
         ("encoding, custom rule", "/%252e%252e/c", "custom-hit"),
         ("default rule, encoding", "/default-hit", "%252e%252e"),
         ("nothing", "/d", UA),
         ("formatting", "/e\\f", UA),
         ("formatting, default rule", "/g\\h", "default-hit"),
         ("formatting, custom rule", "/g\\h", "custom-hit"),
         ("nothing", "/i", UA)]


class Interesting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="oalp_interesting_")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
        for name, (rule_id, rule) in (("default_filter.json", DEFAULT_RULE), ("custom_filter.json", CUSTOM_RULE)):
            with open(os.path.join(cls.tmp, name), "w", encoding="utf-8") as f:
                json.dump({"filters": {"filter": [{"id": rule_id, "rule": rule, "description": "test rule",
                                                   "tags": {"tag": ["id"]}, "impact": "1"}]}}, f)
        with open(os.path.join(cls.tmp, "access.log"), "w", encoding="utf-8", newline="\n") as f:
            for i, (_, path, agent) in enumerate(LINES):
                f.write('10.0.0.%d - - [09/Dec/2026:23:09:%02d +0000] "GET %s HTTP/1.1" 200 %d "-" "%s"\n'
                        % (i, i, path, i, agent))

    def run_oalp(self, *options):
        """(numbers of the lines in .interesting, [(line text, rule id)] of the IDS file)"""
        out = tempfile.mkdtemp(dir=self.tmp)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "oalp.py"), "-i", os.path.join(self.tmp, "access.log"),
                               "-o", os.path.join(out, "out"), *options], cwd=self.tmp, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PYTHONIOENCODING="utf-8"), capture_output=True, text=True,
                              encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        found = []
        for name in (".interesting", ".IDS"):
            path = os.path.join(out, "out_processed%s.csv" % name)
            rows = []
            if os.path.exists(path):
                with open(path, encoding="utf-8", newline="") as f:
                    rows = list(csv.reader(f))[1:]
            found.append(rows)
        return [int(r[0].split(".")[3]) for r in found[0]], [(r[0], r[2]) for r in found[1]]

    def lines(self, *kinds):
        return [i for i, line in enumerate(LINES) if any(kind in line[0] for kind in kinds)]

    def test_each_option_alone(self):
        self.assertEqual(self.run_oalp("-d", "-l")[0], self.lines("encoding"))
        self.assertEqual(self.run_oalp("-d", "-f")[0], self.lines("formatting"))
        self.assertEqual(self.run_oalp("-d", "-p")[0], self.lines("rule"))

    def test_encoding_and_rules(self):
        self.assertEqual(self.run_oalp("-d", "-l", "-p")[0], self.lines("encoding", "rule"))

    def test_formatting_and_rules(self):
        self.assertEqual(self.run_oalp("-d", "-f", "-p")[0], self.lines("formatting", "rule"))
        self.assertEqual(self.run_oalp("-f", "-p")[0], self.lines("formatting", "rule"))

    def test_all_three(self):
        self.assertEqual(self.run_oalp("-d", "-l", "-f", "-p")[0], self.lines("encoding", "formatting", "rule"))

    def test_same_ids_matches_as_with_rules_alone(self):
        # a row that is already suspicious must still be checked against the rules
        want = self.run_oalp("-d", "-p", "-r")[1]
        self.assertEqual(len(want), len(self.lines("rule")))
        for options in (["-l"], ["-f"], ["-l", "-f"]):
            with self.subTest(options=options):
                self.assertEqual(self.run_oalp("-d", "-p", "-r", *options)[1], want)


if __name__ == "__main__":
    unittest.main()
