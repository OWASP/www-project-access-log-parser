"""The header row for a folder of logs: names given with -w go to every file, and without -w every file has its own."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from oalp_test_support import ROOT
from test_mixed_formats import RunOalp, combined, common, iis

NAMES = ["a", "b", "c", "d", "e", "f", "g", "h"]
HEADER_ROW = ("-w", ",".join(NAMES))  # as many as common() has columns


class HeaderRow(RunOalp):
    def write(self, **logs):
        """Write the logs: a="..." is a.log, site__a="..." is site/a.log"""
        for name, (lines, _) in logs.items():
            path = os.path.join(self.source, *name.split("__")) + ".log"
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("".join(line + "\n" for line in lines))

    def run_with_answers(self, answers, *options):
        """(process, folder with the output) of a run that gets these answers to its questions"""
        out = tempfile.mkdtemp(dir=self.tmp)
        return subprocess.run([sys.executable, os.path.join(ROOT, "oalp.py"), "-i", self.source, "-o",
                               os.path.join(out, "out"), *options], cwd=self.tmp, input=answers, capture_output=True,
                              text=True, encoding="utf-8", timeout=60,
                              env=dict(os.environ, PYTHONIOENCODING="utf-8")), out

    def test_names_for_every_file(self):
        logs = {"a": common(1), "b": common(2), "site__c": common(3), "site__d": common(4), "z": common(5)}
        self.write(**logs)
        rows = [row for _, log in logs.values() for row in log[1:]]
        with self.subTest(output="csv"):
            found = self.run_oalp(self.source, *HEADER_ROW)
            self.assertEqual(list(found), ["out_processed.csv"])
            self.assertEqual(found["out_processed.csv"][0], NAMES)
            self.assertEqual(sorted(found["out_processed.csv"][1:]), sorted(rows))
        with self.subTest(output="json"):
            proc, out = self.run_with_answers("", *HEADER_ROW, "--output-format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(os.listdir(out), ["out_processed.jsonl"])
            with open(os.path.join(out, "out_processed.jsonl"), encoding="utf-8") as f:
                objects = [json.loads(line) for line in f]
            self.assertEqual({tuple(o) for o in objects}, {tuple(NAMES)})
            self.assertEqual(sorted(list(o.values()) for o in objects), sorted(rows))
        with self.subTest(output="one for each file"):
            found = self.run_oalp(self.source, *HEADER_ROW, "--multi-file-output")
            self.assertEqual(len(found), len(logs))
            self.assertEqual({tuple(rows[0]) for rows in found.values()}, {tuple(NAMES)})

    def test_files_in_one_subfolder(self):
        self.write(site__a=combined(1), site__b=combined(2), site__c=combined(3))
        want = combined(1)[1] + combined(2)[1][1:] + combined(3)[1][1:]
        self.assertEqual(self.run_oalp(self.source), {"out_processed.csv": want})

    def test_different_formats_in_one_subfolder(self):
        logs = [combined(1), iis(2), common(3)]
        self.write(site__a=logs[0], site__b=logs[1], site__c=logs[2])
        found = self.run_oalp(self.source)
        self.assertEqual(sorted(found.values()), sorted(rows for _, rows in logs))

    def test_question_is_asked_once(self):
        # the names do not fit: oalp.py asks, but not again for every file
        self.write(a=common(1), b=common(2), site__c=common(3))
        for options in ([], ["--multi-file-output"]):
            with self.subTest(options=options):
                proc, out = self.run_with_answers("y\n", "-w", "one,two,three", *options)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.count("Do you want to continue?"), 1)
                self.assertEqual(len(os.listdir(out)), 3 if options else 1)

    def test_question_for_each_number_of_columns(self):
        self.write(a=common(1), b=combined(2), c=combined(3))
        proc, _ = self.run_with_answers("y\n", *HEADER_ROW)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.count("Do you want to continue?"), 1)  # 8 names fit a, not b and c
        self.assertIn("identified the log file appears to have 10", proc.stdout)

    def test_answer_no(self):
        self.write(a=common(1), b=common(2))
        proc, out = self.run_with_answers("n\n", "-w", "one,two,three")
        self.assertEqual(proc.stdout.count("Do you want to continue?"), 1)
        self.assertEqual(os.listdir(out), [])


if __name__ == "__main__":
    unittest.main()
