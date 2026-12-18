"""Web_Log_Deobfuscate's decoding functions, as oalp.py -d uses them."""
import unittest

from oalp_test_support import D, deobfuscate_encoding


class UrlDecode(unittest.TestCase):
    def test_upper_and_lower_case_hex(self):
        # before 2026-12 only upper-case hex was decoded, so %2f stayed encoded
        self.assertEqual(D.urldecode("/a%2fb%2Fc"), "/a/b/c")
        self.assertEqual(D.urldecode("%3c%3E%3d"), "<>=")

    def test_plus_is_a_space_when_the_text_has_none(self):
        # IIS writes spaces in a field as "+"
        self.assertEqual(D.urldecode("Shared+Sub+New"), "Shared Sub New")
        self.assertEqual(D.urldecode("a b+c"), "a b+c")

    def test_text_that_is_not_an_escape_is_kept(self):
        for s in ("100%", "%zz", "a%2", "%u201d", "no escapes"):
            self.assertEqual(D.urldecode(s), s)

    def test_utf8_runs_decode_as_one_character(self):
        # a run of escapes is UTF-8: U+201D, U+2028 and an emoji each come out as one character
        self.assertEqual(D.urldecode("%E2%80%9D"), "\u201d")
        self.assertEqual(D.urldecode("%e2%80%9d"), "\u201d")
        self.assertEqual(D.urldecode("/(X(A))/:%E2%80%9D,1)"), "/(X(A))/:\u201d,1)")
        self.assertEqual(D.urldecode("%E2%80%A8"), "\u2028")
        self.assertEqual(D.urldecode("%F0%9F%98%80"), "\U0001F600")

    def test_invalid_utf8_keeps_one_character_per_byte(self):
        # overlong, stray and cut-off bytes keep the Latin-1 form, so encoding tricks stay visible
        self.assertEqual(D.urldecode("%C0%AE%C0%AE/"), "\xc0\xae\xc0\xae/")
        self.assertEqual(D.urldecode("%FF%2e"), "\xff.")
        self.assertEqual(D.urldecode("%e2%80"), "\xe2\x80")

    def test_nul_is_dropped_and_breaks_a_sequence(self):
        self.assertEqual(D.urldecode("a%00b"), "ab")
        self.assertEqual(D.urldecode("%E2%00%80%9D"), "\xe2\x80\x9d")

    def test_make_visible(self):
        # output shows bidi, zero-width, separator and control characters as \\uXXXX; other text is left alone
        self.assertEqual(D.makeVisible("a\u202eb\u200b\u2028\x85"), "a\\u202Eb\\u200B\\u2028\\u0085")
        for s in ("tab\tcr\rlf\n", "\u201cq\u201d", "\xc0\xae", "caf\xe9 \u65e5\u672c", "\U0001F600"):
            self.assertEqual(D.makeVisible(s), s)

    def test_double_encoding_takes_both_passes(self):
        self.assertEqual(deobfuscate_encoding("%252e%252E"), "..")
        self.assertEqual(deobfuscate_encoding("/x%2523Const%2520P%253d1"), "/x#Const P=1")


class ReplaceUnicodeChar(unittest.TestCase):
    def test_text_after_an_escape_is_kept(self):
        # before 2026-12 only the last 4 characters after each %uXXXX were kept: "/x”efgh tail"
        self.assertEqual(D.replaceUnicodeChar("/x%u201Dabcdefgh%u2028tail"), "/x”abcdefgh tail")
        self.assertEqual(D.replaceUnicodeChar("%u0053hared%u0020Sub"), "Shared Sub")

    def test_short_remainders(self):
        # 1-3 characters after the escape were mixed with its hex digits before
        self.assertEqual(D.replaceUnicodeChar("%u0041b"), "Ab")
        self.assertEqual(D.replaceUnicodeChar("%u0041bcd"), "Abcd")

    def test_text_before_the_first_escape_is_not_hex(self):
        # "cafe" was read as the escape 쫾 before
        self.assertEqual(D.replaceUnicodeChar("cafe%u2028"), "cafe ")

    def test_case_of_u_and_hex(self):
        self.assertEqual(D.replaceUnicodeChar("%U0041%u0042%u00e9"), "ABé")

    def test_incomplete_escapes_stay(self):
        # these raised UnicodeDecodeError ("truncated \uXXXX escape") before
        for s in ("%u12", "x%u", "%u", "%uzzzz", "%u12g4"):
            self.assertEqual(D.replaceUnicodeChar(s), s)

    def test_surrogate_pair_is_one_character(self):
        self.assertEqual(D.replaceUnicodeChar("%uD83D%uDE00!"), "\U0001f600!")

    def test_lone_surrogate_stays_encoded(self):
        # a lone surrogate cannot be written to oalp.py's UTF-8 output
        self.assertEqual(D.replaceUnicodeChar("%uD83Dx"), "%uD83Dx")
        self.assertEqual(D.replaceUnicodeChar("%uDE00"), "%uDE00")
        "".join(D.replaceUnicodeChar(s) for s in ("%uD83Dx", "%uDE00")).encode("utf-8")

    def test_no_escape_is_unchanged(self):
        self.assertEqual(D.replaceUnicodeChar("plain /path?q=1"), "plain /path?q=1")


class DeobfuscateEncoding(unittest.TestCase):
    def test_time_zone_column_is_left_alone(self):
        self.assertEqual(deobfuscate_encoding("+0000]"), "+0000]")

    def test_nemesiis_payload(self):
        col = "/x%u201D%u0053hared+Sub+New()%u2028"
        self.assertEqual(deobfuscate_encoding(col), "/x”Shared Sub New() ")


if __name__ == "__main__":
    unittest.main()
