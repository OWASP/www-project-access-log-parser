"""default_filter.json and custom_filter.json: the files themselves, and the IIS / NemesIIS rules applied the way
oalp.py applies them (oalp_test_support.classify)."""
import json
import re
import unittest

from oalp_test_support import (ATTACK, BENIGN, CUSTOM, CUSTOM_FILTER, DEFAULT, DEFAULT_FILTER, NEW, NEW_CUSTOM,
                               NEW_DEFAULT, DETECTION_NAME_QUERIES, classify)

# PHPIDS rules whose upper-case literals were lower-cased in 2026-12: oalp.py lower-cases each column first, so 73
# (%SYSTEMROOT%) and 80 (<![CDATA[, DOCTYPE) never matched at all, and 37 ([CDATA) and 48 (SET @var) lost those
# branches. (rule id, text the repaired part must match)
LOWER_CASED = [
    ("37", "<![CDATA[x]]>"),
    ("48", "1;SET @a=1"),
    ("73", "file=%SystemRoot%\\win.ini"),
    ("80", "<![CDATA[x]]>"),
    ("80", "<!DOCTYPE foo [<!ENTITY x SYSTEM 'file:///c:/windows/win.ini'>]>"),
]


def upper_case_literals(rule):
    """Upper-case letters in a rule, leaving out escapes (\\S \\W ...), inline flags and group names."""
    stripped = re.sub(r"\\[A-Za-z]|\(\?[a-zA-Z]+\)|\(\?P<[^>]+>", "", rule)
    return re.findall(r"[A-Z]", stripped)


class FilterFiles(unittest.TestCase):
    def test_files_load_and_every_rule_compiles(self):
        for path in (DEFAULT_FILTER, CUSTOM_FILTER):
            with open(path, encoding="utf-8") as f:
                entries = json.load(f)["filters"]["filter"]
            self.assertTrue(entries)
            for x in entries:
                re.compile(x["rule"])
                self.assertTrue(x["description"])
                self.assertTrue(x["tags"]["tag"])
                self.assertTrue(x["impact"].isdigit())

    def test_descriptions_have_no_pipe(self):
        # oalp.py logs id|description|matched text and splits it at the first two "|"
        for rid, _, entry in DEFAULT + CUSTOM:
            self.assertNotIn("|", entry["description"], rid)

    def test_ids_are_unique_across_both_files(self):
        ids = [rid for rid, _, _ in DEFAULT + CUSTOM]
        self.assertEqual(len(ids), len(set(ids)))

    def test_new_rules_come_first(self):
        # oalp.py logs only the first matching rule, so the specific rules go before the generic ones
        self.assertEqual([rid for rid, _, _ in DEFAULT[:len(NEW_DEFAULT)]], NEW_DEFAULT)
        self.assertEqual([rid for rid, _, _ in CUSTOM[:len(NEW_CUSTOM)]], NEW_CUSTOM)

    def test_rules_are_lower_case(self):
        # oalp.py lower-cases each column before matching, so an upper-case literal can never match
        for rid, rx, _ in DEFAULT + CUSTOM:
            self.assertEqual(upper_case_literals(rx.pattern), [], rid)

    def test_lower_cased_rules_match_what_they_were_written_for(self):
        rules = {rid: rx for rid, rx, _ in DEFAULT}
        for rid, text in LOWER_CASED:
            with self.subTest(rule=rid, text=text):
                self.assertTrue(rules[rid].search(text.lower()))


class IisRules(unittest.TestCase):
    def test_attack_columns(self):
        for column, want in ATTACK:
            with self.subTest(column=column[:80]):
                self.assertEqual(classify(column), want)

    def test_every_new_rule_has_an_attack_case(self):
        self.assertEqual({want for _, want in ATTACK}, NEW)

    def test_benign_columns(self):
        for column in BENIGN:
            with self.subTest(column=column[:80]):
                self.assertNotIn(classify(column), NEW)

    def test_custom_rules_see_raw_columns_without_deobfuscation(self):
        # without -d the custom rules get the raw column: "+" counts as a space and lower-case %xx is accepted
        self.assertEqual(classify("q=cmd+/c+powershell", deobfuscate=False), "5092")
        self.assertIsNone(classify("/%57in%53xS/x", deobfuscate=False))
        self.assertEqual(classify("/%57in%53xS/x"), "5089")

    def test_percent_u_ascii_is_caught_raw_by_rule_13(self):
        # PHPIDS rule 13 matches any %u00xx, %uffxx or %ueXxx on the raw column, so %u-encoded ASCII never reaches
        # the custom rules; the line is still logged, with rule 13's label
        self.assertEqual(classify("/x%u0053hared%u0020Sub%u0020New"), "13")

    def test_long_stem_threshold(self):
        # 259 characters pass the legacy path check; NemesIIS pads past it
        self.assertNotIn(classify("/" + "a" * 258), NEW)
        self.assertEqual(classify("/" + "a" * 259), "93")

    def test_cookieless_tokens(self):
        # ASP.NET's own cookieless tokens are S(), A() and F() with 24-character values; NemesIIS uses X(), and was also
        # seen with S(A), A(...) and F(A)
        for token in ("S", "A", "F"):
            self.assertNotIn(classify("/(%s(lit3py55t21z5v55vlm25s))/default.aspx" % token), NEW)
            self.assertEqual(classify("/(%s(A))/default.aspx" % token), "85")
        self.assertEqual(classify("/(x(a))/default.aspx"), "85")


# rules narrowed in 2026-12 so antivirus detection names in lookup queries stop matching: (rule id, file, attacks each must still
# match). Checked on the rule alone, lower-cased like oalp.py
NARROWED = [
    ("22", "default", ["x=window.location", "a=top.location.href", "y=self.close()", "q=this.constructor"]),
    ("27", "default", ["x=javascript:alert(1)", "url=file:///etc/passwd", "page=php://filter/resource=index",
                       "u=vbscript:msgbox(1)", "x=expect://id"]),
    ("32", "default", ["<svg/onload=alert(1)>", "\"/onmouseover=alert(1)//", "x\"onerror=alert(1)"]),
    ("5082", "custom", ["1+and+exp(~(select+1))", "1;select+@@version", "x=extractvalue(1,concat(0x7e,version()))",
                        "1 and updatexml(1,concat(0x7e,user()),1)", "id=1+and+1=1-"]),
]


class TiaApiFalsePositives(unittest.TestCase):
    def test_detection_names_are_not_attacks(self):
        for query in DETECTION_NAME_QUERIES:
            with self.subTest(query=query):
                self.assertIsNone(classify(query))

    def test_narrowed_rules_still_match_attacks(self):
        rules = {rid: rx for rid, rx, _ in DEFAULT + CUSTOM}
        for rid, _, attacks in NARROWED:
            for text in attacks:
                with self.subTest(rule=rid, text=text):
                    self.assertTrue(rules[rid].search(text.lower()))


if __name__ == "__main__":
    unittest.main()
