"""apk scheme and the generic digit/letter runs (GitHub #120)."""

import unittest

import tests._safety_net  # noqa: F401

from vigil_agent.versions import compare


class ApkTests(unittest.TestCase):
    def check(self, a, b, want):
        self.assertEqual(compare(a, b, "apk"), want, f"{a} vs {b}")
        self.assertEqual(compare(b, a, "apk"), -want, f"{b} vs {a}")

    def test_revision_is_numeric(self):
        self.check("1.36.1-r15", "1.36.1-r2", 1)

    def test_more_numbers_is_newer(self):
        self.check("1.2.1", "1.2", 1)
        self.check("1.10", "1.9", 1)

    def test_letter(self):
        self.check("1.1.1w", "1.1.1", 1)
        self.check("1.1.1w-r0", "1.1.1v-r9", 1)

    def test_suffixes(self):
        self.check("1.0_rc1", "1.0", -1)
        self.check("1.0_alpha2", "1.0_beta1", -1)
        self.check("1.0_rc2", "1.0_rc10", -1)
        self.check("1.0_p1", "1.0", 1)
        self.check("1.0_p1", "1.0.1", -1)

    def test_equal(self):
        self.assertEqual(compare("2.4.1-r0", "2.4.1-r0", "apk"), 0)
        self.assertEqual(compare("2.4.1", "2.4.1-r0", "apk"), 0)

    def test_invalid_falls_back_to_generic(self):
        self.assertEqual(compare("weird-1", "weird-2", "apk"), -1)


class GenericTests(unittest.TestCase):
    def check(self, a, b, want):
        self.assertEqual(compare(a, b, "generic"), want, f"{a} vs {b}")
        self.assertEqual(compare(b, a, "generic"), -want, f"{b} vs {a}")

    def test_trailing_letter_is_newer(self):
        self.check("1.1.1w", "1.1.1", 1)
        self.check("1.1.1w", "1.1.1v", 1)

    def test_mixed_runs(self):
        self.check("1.36.1-r15", "1.36.1-r2", 1)
        self.check("2.0b10", "2.0b9", 1)

    def test_prerelease_word_is_older(self):
        self.check("1.0rc1", "1.0", -1)
        self.check("1.0-beta", "1.0", -1)

    def test_zero_padding(self):
        self.assertEqual(compare("1.0", "1.0.0", "generic"), 0)

    def test_number_beats_word(self):
        self.check("1.0.1", "1.0.beta", 1)


if __name__ == "__main__":
    unittest.main()
