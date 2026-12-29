"""oalp.py on a folder whose logs have different formats: the format of one file must not change how another is read.
Also JSON logs (-j) with text other than English."""
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from oalp_test_support import CUSTOM_FILTER, DEFAULT_FILTER, ROOT

COMMON_HEADER = ["ip", "identd", "user", "time", "offset", "request", "status", "size"]
COMBINED_HEADER = COMMON_HEADER + ["referrer", "useragent"]
IIS_FIELDS = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status"
UA = "Mozilla/5.0 (X11; Linux x86_64)"
CUT_LINE = "10.0.9.9 - - [09/Dec"  # what log rotation or a crash can leave of a line
COUNT = 40


def common(n):
    """(log lines, the CSV rows for them) of file n."""
    lines = ['10.0.%d.%d - - [09/Dec/2026:23:09:%02d +0000] "GET /p%d HTTP/1.1" 200 %d' % (n, i, i, i, i)
             for i in range(COUNT)]
    rows = [["10.0.%d.%d" % (n, i), "-", "-", "2026-12-09 23:09:%02d" % i, "+0000]", "GET /p%d HTTP/1.1" % i, "200",
             str(i)] for i in range(COUNT)]
    return lines, [COMMON_HEADER] + rows


def combined(n):
    lines, rows = common(n)
    return ['%s "-" "%s"' % (line, UA) for line in lines], [COMBINED_HEADER] + [row + ["-", UA] for row in rows[1:]]


def iis(n):
    rows = [["2026-12-09", "00:00:%02d" % i, "10.0.0.5", "GET", "/x%d" % i, "-", "443", "-", "10.0.%d.%d" % (n, i),
             UA.replace(" ", "+"), "200"] for i in range(COUNT)]
    head = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", "#Date: 2026-12-09 00:00:00",
            "#Fields: " + IIS_FIELDS]
    return head + [" ".join(row) for row in rows], [IIS_FIELDS.split()] + rows


class RunOalp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="oalp_mixed_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # oalp.py opens the rule files from the working folder
        shutil.copy(DEFAULT_FILTER, self.tmp)
        shutil.copy(CUSTOM_FILTER, self.tmp)
        self.source = os.path.join(self.tmp, "in")
        os.makedirs(self.source)

    def run_oalp(self, source, *options):
        """{output file name: rows} for the CSV files oalp.py writes"""
        out = tempfile.mkdtemp(dir=self.tmp)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "oalp.py"), "-i", source, "-o",
                               os.path.join(out, "out"), *options], cwd=self.tmp, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PYTHONIOENCODING="utf-8"), capture_output=True, text=True,
                              encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        found = {}
        for name in os.listdir(out):
            if name.endswith(".csv"):
                with open(os.path.join(out, name), encoding="utf-8", newline="") as f:
                    found[name] = list(csv.reader(f))
        return found


class MixedFormats(RunOalp):
    def check(self, *logs):
        for i, (lines, _) in enumerate(logs):
            path = os.path.join(self.source, "f%d" % i, "f%d.log" % i) if i % 2 else \
                os.path.join(self.source, "f%d.log" % i)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("".join(line + "\n" for line in lines))
        with self.subTest(output="one for each file"):
            # several times: the files are read by threads
            for _ in range(3):
                found = self.run_oalp(self.source, "--multi-file-output")
                for i, (_, rows) in enumerate(logs):
                    self.assertEqual(self.without_cut_line(found["outf%d.log_processed.csv" % i]), rows)
        with self.subTest(output="one for each format"):
            found = self.run_oalp(self.source)
            for rows in found.values():
                self.assertEqual({len(row) for row in rows}, {len(rows[0])}, rows[0])
            got = [row for rows in found.values() for row in self.without_cut_line(rows)[1:]]
            self.assertEqual(sorted(got), sorted(row for _, rows in logs for row in rows[1:]))

    @staticmethod
    def without_cut_line(rows):
        return [row for row in rows if row[0] != CUT_LINE.split()[0]]

    def test_common_and_combined(self):
        self.check(common(1), combined(2), common(3), combined(4))

    def test_combined_and_common(self):
        self.check(combined(1), common(2), combined(3), common(4))

    def test_iis_before_apache(self):
        self.check(iis(1), combined(2), iis(3), common(4))

    def test_apache_before_iis(self):
        self.check(combined(1), iis(2), common(3), iis(4))

    def test_cut_first_line(self):
        # the number of columns comes from the line that gives the header, not from a cut line before it
        for position in (0, 1):
            logs = [combined(1), combined(2)]
            logs[position] = ([CUT_LINE] + logs[position][0], logs[position][1])
            with self.subTest(position=position):
                self.check(*logs)


class JsonText(RunOalp):
    REQUEST = "GET /\u65e5\u672c/caf\u00e9/\u0441\u0442\u0440 HTTP/1.1"

    def check(self, data, request=REQUEST):
        path = os.path.join(self.source, "in.json")
        with open(path, "wb") as f:
            f.write(data)
        rows = self.run_oalp(path, "-j")["out_processed.csv"]
        self.assertEqual(rows[1:], [["10.0.0.1", "bob", "09/Dec/2026:23:09:01", request, "200", "5"]])

    def entries(self, request=REQUEST, **options):
        return json.dumps([{"ip": "10.0.0.1", "user": "bob", "date": "09/Dec/2026:23:09:01", "request": request,
                            "status": 200, "size": 5}], indent=0, **options)

    def test_escaped(self):
        self.check(self.entries().encode("ascii"))

    def test_utf8(self):
        self.check(self.entries(ensure_ascii=False).encode("utf-8"))

    def test_byte_order_mark(self):
        for encoding in ("utf-8-sig", "utf-16"):  # as Windows PowerShell writes them
            with self.subTest(encoding=encoding):
                self.check(self.entries(ensure_ascii=False).encode(encoding))

    def test_half_a_character(self):
        # valid JSON, but not a character that can be written: must not stop the file
        self.check(self.entries("GET /\ud83d HTTP/1.1").encode("ascii"), "GET /\\ud83d HTTP/1.1")


if __name__ == "__main__":
    unittest.main()
