"""No address is served twice: Django would quietly answer with the first one."""

from collections import Counter

from django.test import SimpleTestCase
from django.urls import URLPattern, get_resolver


def _addresses(patterns, prefix=""):
    for entry in patterns:
        address = prefix + str(entry.pattern)
        if isinstance(entry, URLPattern):
            yield address
        else:
            yield from _addresses(entry.url_patterns, address)


class RouteTests(SimpleTestCase):
    def test_no_route_hides_another(self):
        twice = [address for address, count in
                 Counter(_addresses(get_resolver().url_patterns)).items() if count > 1]
        self.assertEqual(twice, [])
