"""oalp.py itself on a small IIS log: -m (IIS) -p (rules) -r (log rule matches) -d (deobfuscate). Checks that the
rule files and Web_Log_Deobfuscate work in oalp.py as oalp_test_support says they do."""
import collections
import csv
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from oalp_test_support import ATTACK, BENIGN, CUSTOM_FILTER, DEFAULT_FILTER, NEW, ROOT, SHORT_U_ESCAPES, D, detect_line

HEADER = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-12-09 00:00:00\n"
          "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
          "cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n")
UA = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64;+rv:137.0)+Gecko/20100101+Firefox/137.0"


def log_fields(i, column):
    """The space-separated fields of one IIS log line; a column that is not a path goes in cs-uri-query."""
    stem, query = (column, "-") if column.startswith("/") else ("/x.aspx", column)
    return ["2026-12-09", "00:%02d:%02d" % (i // 60, i % 60), "10.0.0.5", "GET", stem, query, "443", "-",
            "198.51.100.%d" % (i % 250), UA, "-", "500", "0", "0", "133"]


class OalpCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="oalp_test_")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
        log_dir = os.path.join(cls.tmp, "in")
        os.makedirs(log_dir)
        # the short %u escapes come first: every line after them must still be read
        # then a %u-encoded payload, for the decoded output (PHPIDS rule 13 labels it)
        cls.short_u = [log_fields(i, c) for i, c in enumerate(SHORT_U_ESCAPES + ["/x%u0053hared%u0020Sub%u0020New"])]
        n = len(cls.short_u)
        cls.attack = [(log_fields(n + i, c), want) for i, (c, want) in enumerate(ATTACK)]
        cls.benign = [log_fields(n + len(ATTACK) + i, c) for i, c in enumerate(BENIGN)]
        with open(os.path.join(log_dir, "u_ex261209.log"), "w", encoding="utf-8", newline="\r\n") as f:
            f.write(HEADER)
            for fields in cls.short_u + [fl for fl, _ in cls.attack] + cls.benign:
                f.write(" ".join(fields) + "\n")
        # a second log: oalp.py appends every file's matches to one IDS file, which gets one header row
        with open(os.path.join(log_dir, "u_ex261210.log"), "w", encoding="utf-8", newline="\r\n") as f:
            f.write(HEADER)
            cls.second = [log_fields(0, "/elmah.axd"), log_fields(1, "/Content/site.css")]
            for fields in cls.second:
                f.write(" ".join(fields) + "\n")
        # oalp.py opens default_filter.json from the working folder and custom_filter.json from -c (its default)
        shutil.copy(DEFAULT_FILTER, cls.tmp)
        shutil.copy(CUSTOM_FILTER, cls.tmp)
        out = os.path.join(cls.tmp, "run")
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
        cls.proc = subprocess.run([sys.executable, os.path.join(ROOT, "oalp.py"), "-i", log_dir, "-o", out,
                                   "-m", "-p", "-r", "-d"], cwd=cls.tmp, env=env, capture_output=True, text=True,
                                  encoding="utf-8", timeout=300)
        cls.ids_header, cls.ids_rows = None, []
        if os.path.exists(out + "_processed.IDS.csv"):
            with open(out + "_processed.IDS.csv", encoding="utf-8", newline="") as f:
                rows = list(csv.reader(f))
            cls.ids_header, cls.ids_rows = rows[0], rows[1:]
        cls.processed = ""
        if os.path.exists(out + "_processed.csv"):
            with open(out + "_processed.csv", encoding="utf-8") as f:
                cls.processed = f.read()

    def test_run_completes(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stdout + self.proc.stderr)
        self.assertIn("Completed!", self.proc.stdout)

    def test_logged_rows_are_what_the_mirror_expects(self):
        # one IDS row per detected line: rule id and the text it matched
        lines = self.short_u + [fl for fl, _ in self.attack] + self.benign + self.second
        # oalp.py writes the matched text with hidden characters shown as \\uXXXX
        want = collections.Counter((d[0], D.makeVisible(d[1])) for d in map(detect_line, lines) if d)
        got = collections.Counter((r[0], r[2]) for r in self.ids_rows)
        self.assertEqual(got - want, collections.Counter(), "logged by oalp.py, not expected")
        self.assertEqual(want - got, collections.Counter(), "expected, not logged by oalp.py")

    def test_ids_file_is_valid_csv_with_one_header(self):
        # before 2026-12 the header was written for every input file, as "ID,"Description","match"
        self.assertEqual(self.ids_header, ["ID", "Description", "match"])
        self.assertNotIn(["ID", "Description", "match"], self.ids_rows)
        self.assertTrue(all(len(r) == 3 for r in self.ids_rows))
        # matched text with quotes and "|" comes back as it was matched
        matched = {r[2] for r in self.ids_rows}
        self.assertIn('/a"b.aspx', matched)
        self.assertIn("c=cmd+/c+whoami|echo+RCE:1", matched)

    def test_each_attack_line_gets_its_rule(self):
        for fields, want in self.attack:
            with self.subTest(column=(fields[4] + " " + fields[5])[:80]):
                self.assertEqual((detect_line(fields) or (None,))[0], want)

    def test_benign_lines_get_no_iis_rule(self):
        for fields in self.benign:
            found = detect_line(fields)
            self.assertNotIn(found[0] if found else None, NEW, fields[4:6])

    def test_short_unicode_escapes_do_not_stop_the_file(self):
        # before 2026-12 these raised UnicodeDecodeError, which oalp.py handled as a file that is not UTF-8
        self.assertNotIn("not encoded in UTF-8", self.proc.stdout + self.proc.stderr)
        self.assertNotIn("backup encoding", self.proc.stdout + self.proc.stderr)
        self.assertIn("/a%u12", self.processed)
        self.assertIn("/xShared Sub New", self.processed)  # a later line, decoded

    def test_decoded_output_keeps_text_after_unicode_escapes(self):
        # Web_Log_Deobfuscate's %uXXXX handling, through oalp.py -d: "Sared 0Sub 0New" before the fix
        self.assertIn("/xShared Sub New", self.processed)
        self.assertNotIn("Sared", self.processed)


if __name__ == "__main__":
    unittest.main()
