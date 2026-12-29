"""oalp.py --output-format json: one JSON object on each line, with the values of the CSV output and the right names."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from oalp_test_support import ATTACK, BENIGN, ROOT
from test_mixed_formats import COMBINED_HEADER, COMMON_HEADER, IIS_FIELDS, RunOalp, combined, common, iis
from test_oalp_cli import HEADER, log_fields

JSON = ("--output-format", "json")


def objects(rows):
    """The JSON objects for CSV rows with a header."""
    return [dict(zip(rows[0], row)) for row in rows[1:]]


class JsonOutput(RunOalp):
    def write(self, name, lines, encoding="utf-8"):
        path = os.path.join(self.source, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding=encoding, newline="\n") as f:
            f.write("".join(line + "\n" for line in lines))
        return path

    def run_json(self, source, *options, out=None):
        """{output file name: objects} for the files oalp.py writes"""
        out = out or tempfile.mkdtemp(dir=self.tmp)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "oalp.py"), "-i", source, "-o",
                               os.path.join(out, "out"), *JSON, *options], cwd=self.tmp, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PYTHONIOENCODING="utf-8"), capture_output=True, text=True,
                              encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        found = {}
        for name in os.listdir(out):
            if name.endswith("jLogs"):  # with -j, the converted copy of the input
                continue
            self.assertTrue(name.endswith(".jsonl"), name)
            with open(os.path.join(out, name), encoding="utf-8", newline="\n") as f:
                found[name] = [json.loads(line) for line in f]
        return found

    def check_same_as_csv(self, source, *options):
        found = self.run_json(source, *options)
        want = self.run_oalp(source, *options)
        self.assertEqual({name.replace(".jsonl", ".csv") for name in found}, set(want))
        for name, rows in want.items():
            with self.subTest(file=name):
                self.assertGreater(len(rows), 1)
                self.assertEqual(found[name.replace(".csv", ".jsonl")], objects(rows))

    def test_iis_same_as_csv(self):
        columns = [column for column, _ in ATTACK] + BENIGN
        path = self.write("u_ex.log", HEADER.splitlines() + [" ".join(log_fields(i, c)) for i, c in enumerate(columns)])
        self.check_same_as_csv(path, "-m", "-p", "-r", "-d", "-l")

    def test_apache_same_as_csv(self):
        columns = [column.replace('"', '\\"') for column, _ in ATTACK] + BENIGN
        lines, _ = combined(1)
        lines += ['10.0.1.1 - - [09/Dec/2026:23:09:01 +0000] "GET %s HTTP/1.1" 200 5 "-" "x"' % c for c in columns]
        self.check_same_as_csv(self.write("access.log", lines), "-p", "-r", "-d", "-l", "-f")

    def test_json_input(self):
        path = self.write("in.json", [json.dumps([{"ip": "10.0.0.1", "user": "bob", "date": "09/Dec/2026:23:09:01",
                                                   "request": "GET /\u65e5\u672c HTTP/1.1", "status": 200, "size": 5}])])
        self.assertEqual(self.run_json(path, "-j")["out_processed.jsonl"],
                         [{"ip": "10.0.0.1", "user": "bob", "date": "09/Dec/2026:23:09:01",
                           "request": "GET /\u65e5\u672c HTTP/1.1", "status": "200", "size": "5"}])

    def test_mixed_formats(self):
        logs = [combined(1), iis(2), common(3), combined(4)]
        for i, (lines, _) in enumerate(logs):
            self.write("f%d.log" % i, lines)
        want = [objects(rows) for _, rows in logs]
        with self.subTest(output="one file"):
            # CSV needs a file for each format, JSON does not
            self.assertEqual(self.run_json(self.source), {"out_processed.jsonl": sum(want, [])})
        with self.subTest(output="one for each file"):
            found = self.run_json(self.source, "--multi-file-output")
            self.assertEqual([found["outf%d.log_processed.jsonl" % i] for i in range(4)], want)

    def test_names_do_not_come_from_another_file(self):
        self.write("a.log", combined(1)[0])
        path = self.write("b.log", ["one two three", "four five six"])
        want = [{"column1": "one", "column2": "two", "column3": "three"},
                {"column1": "four", "column2": "five", "column3": "six"}]
        self.assertEqual(self.run_json(path)["out_processed.jsonl"], want)
        self.assertEqual(self.run_json(self.source)["out_processed.jsonl"][-2:], want)

    def test_iis_fields_change_within_a_file(self):
        lines, rows = iis(1)
        lines += ["#Fields: date time cs-uri-stem sc-status", "2026-12-09 01:00:00 /later 404"]
        found = self.run_json(self.write("u_ex.log", lines))["out_processed.jsonl"]
        self.assertEqual(found, objects(rows) + [{"date": "2026-12-09", "time": "01:00:00", "cs-uri-stem": "/later",
                                                  "sc-status": "404"}])

    def test_more_columns_than_names(self):
        lines, rows = iis(1)
        found = self.run_json(self.write("u_ex.log", lines + [lines[-1] + " extra"]))["out_processed.jsonl"]
        self.assertEqual(found[-1], dict(objects(rows)[-1], column12="extra"))
        self.assertEqual(len(IIS_FIELDS.split()), 11)

    def test_names_that_repeat(self):
        path = self.write("access.log", common(1)[0])
        found = self.run_json(path, "-w", "ip,x,x,time,offset,request,status,x")["out_processed.jsonl"]
        self.assertEqual(list(found[0]), ["ip", "x", "x_2", "time", "offset", "request", "status", "x_3"])
        self.assertEqual(list(found[0].values()), common(1)[1][1])

    def test_file_that_is_not_utf8(self):
        # the rest of the file is read again in another encoding, and still needs its names
        lines, rows = common(1)
        path = self.write("access.log", lines * 300 + [lines[0].replace("/p0", "/caf\xe9")] + lines, "latin-1")
        found = self.run_json(path)["out_processed.jsonl"]
        self.assertEqual(len(found), len(lines) * 301 + 1)
        self.assertEqual({tuple(row) for row in found}, {tuple(COMMON_HEADER)})
        self.assertEqual(found[-len(lines):], objects(rows))

    def test_second_run_is_added(self):
        path = self.write("access.log", combined(1)[0])
        out = tempfile.mkdtemp(dir=self.tmp)
        for run in (1, 2):
            found = self.run_json(path, out=out)["out_processed.jsonl"]
            self.assertEqual(found, objects(combined(1)[1]) * run)

    def test_option(self):
        path = self.write("access.log", combined(1)[0])
        self.assertEqual(self.run_oalp(path, "--output-format", "csv"), {"out_processed.csv": combined(1)[1]})
        self.assertEqual(self.run_oalp(path)["out_processed.csv"][0], COMBINED_HEADER)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "oalp.py"), "-i", path, "-o", "out", "-e", "xml"],
                              cwd=self.tmp, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid choice", proc.stderr)


if __name__ == "__main__":
    unittest.main()
