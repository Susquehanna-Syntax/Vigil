"""The parts shared with the other SQSY apps are copies, and stay as they came."""

import hashlib
import re

from django.conf import settings
from django.test import SimpleTestCase


class SharedPartsTests(SimpleTestCase):
    def test_nobody_changed_a_copy(self):
        copies = sorted((settings.BASE_DIR / "static").glob("*/shared/*"))
        self.assertGreater(len(copies), 3)
        for copy in copies:
            with self.subTest(copy=copy.name):
                note, text = copy.read_text().split("\n", 1)
                checksum = re.search(r"sha256 (\w+)", note)[1]
                changed = "Change it in the design-language repo, then run its shared/copy.py."
                self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), checksum, changed)
