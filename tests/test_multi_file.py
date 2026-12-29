"""oalp.py on JSON logs (-j, --field-names) and on a folder with one output file per input (--multi-file-output), where
the files are read by several threads at once: every output file must hold its own input's rows, and no others."""
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from oalp_test_support import CUSTOM_FILTER, DEFAULT_FILTER, ROOT

JSON_HEADER = ["ip", "user", "date", "request", "status", "size"]
OTHER_NAMES = {"ip": "client", "user": "who", "date": "when", "request": "req", "status": "code", "size": "bytes"}


def json_entries(file_number, count=30, names=None):
    """Log entries for one JSON file. The IP address says which file (3rd number) and row (4th) an entry is from."""
    names = names or {}
    entries = []
    for i in range(1, count + 1):
        entry = {"ip": "10.1.%d.%d" % (file_number, i), "user": "bob", "date": "09/Dec/2026:23:09:%02d" % (i % 60),
                 "request": "GET /page%d HTTP/1.1" % i, "status": 200, "size": i}
        entries.append({names.get(k, k): v for k, v in entry.items()})
    return entries


def json_rows(entries):
    """The CSV rows oalp.py should write for json_entries' (default) entries."""
    return [[str(e[k]) for k in JSON_HEADER] for e in entries]


class RunOalp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="oalp_multi_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # oalp.py opens the rule files from the working folder
        shutil.copy(DEFAULT_FILTER, self.tmp)
        shutil.copy(CUSTOM_FILTER, self.tmp)

    def write(self, path, text):
        path = os.path.join(self.tmp, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def write_json(self, path, entries):
        return self.write(path, json.dumps(entries, indent=0) + "\n")

    def run_oalp(self, source, name, *options):
        """Run oalp.py; returns the folder its output files (out...) are in."""
        out = os.path.join(self.tmp, name)
        os.makedirs(out)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "oalp.py"), "-i", os.path.join(self.tmp, source),
                               "-o", os.path.join(out, "out"), *options], cwd=self.tmp, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PYTHONIOENCODING="utf-8"), capture_output=True, text=True,
                              encoding="utf-8", timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("Error", proc.stdout + proc.stderr)
        return out

    def rows(self, *path):
        with open(os.path.join(*path), encoding="utf-8", newline="") as f:
            return list(csv.reader(f))


class JsonFieldNames(RunOalp):
    def check(self, *options, names=OTHER_NAMES):
        self.write_json("in.json", json_entries(1, names=names))
        out = self.run_oalp("in.json", "run", "-j", *options)
        self.assertEqual(self.rows(out, "out_processed.csv"), [JSON_HEADER] + json_rows(json_entries(1)))

    def test_default_names(self):
        self.check(names=None)

    def test_names_as_a_list(self):
        self.check("--field-names", ", ".join("%s: %s" % kv for kv in OTHER_NAMES.items()))

    def test_names_as_json(self):
        # what --help asks for; also the only form for names with characters other than letters, digits and "_"
        names = dict(OTHER_NAMES, ip="remote-addr", date="@when")
        self.check("--field-names", json.dumps(names), names=names)


class MultiFileOutput(RunOalp):
    def test_each_json_file_keeps_its_own_rows(self):
        files = range(1, 9)
        for n in files:
            self.write_json("in/log%d.json" % n, json_entries(n))
        out = self.run_oalp("in", "run", "-j", "--multi-file-output")
        for n in files:
            with self.subTest(file=n):
                self.assertEqual(self.rows(out, "outlog%d.json_processed.csv" % n),
                                 [JSON_HEADER] + json_rows(json_entries(n)))
        self.assertEqual(len(os.listdir(out)), len(files), os.listdir(out))  # no temporary files left behind

    def test_json_files_with_the_same_name_in_two_folders(self):
        # both are written to one output file: it must hold the rows of both
        self.write_json("in/a/access.json", json_entries(1))
        self.write_json("in/b/access.json", json_entries(2))
        out = self.run_oalp("in", "run", "-j", "--multi-file-output")
        got = [r for r in self.rows(out, "outaccess.json_processed.csv") if r != JSON_HEADER]
        self.assertEqual(sorted(got), sorted(json_rows(json_entries(1) + json_entries(2))))

    def test_suspicious_rows_are_the_same_as_for_one_file(self):
        # one thread's suspicious row must not be lost, or logged for another file, because of the other threads
        # one rule only: with all of them this takes half a minute
        rule = {"id": "1", "rule": "wget", "description": "test rule", "tags": {"tag": ["id"]}, "impact": "1"}
        for name in ("default_filter.json", "custom_filter.json"):
            self.write(name, json.dumps({"filters": {"filter": [rule]}}))
        files = range(1, 7)
        for n in files:
            lines = []
            for i in range(3000):
                path = "/?x=wget(1)" if i % 7 == n else "/%252e%252e/a" if i % 11 == n else "/page%d" % i
                lines.append('10.2.%d.%d - - [09/Dec/2026:23:%02d:09 +0000] "GET %s HTTP/1.1" 200 %d "-" "Mozilla/5.0"\n'
                             % (n, i % 250, i % 60, path, i))
            self.write("in/log%d.log" % n, "".join(lines))
        options = ("-p", "-r", "-d", "-l")
        out = self.run_oalp("in", "multi", *options, "--multi-file-output")
        for n in files:
            alone = self.run_oalp("in/log%d.log" % n, "alone%d" % n, *options)
            for kind in ("", ".interesting", ".IDS"):
                with self.subTest(file=n, kind=kind or "rows"):
                    want = self.rows(alone, "out_processed%s.csv" % kind)
                    got = self.rows(out, "outlog%d.log_processed%s.csv" % (n, kind))
                    self.assertGreater(len(want), 400)
                    self.assertEqual(len(got), len(want))
                    self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
