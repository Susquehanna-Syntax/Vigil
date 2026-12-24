"""A query made while a module loads belongs to no request.

A site-scoped manager answers such a query with nothing, for good, so a
serializer field that keeps one refuses every row. The field must be given the
manager (``Model.objects``), which it asks again on each request.
"""

from django.db.models import QuerySet
from django.test import SimpleTestCase
from django.urls import get_resolver
from rest_framework import serializers

from vigil.scoping import SiteScopedManager


def _subclasses(cls):
    for child in cls.__subclasses__():
        yield child
        yield from _subclasses(child)


class SerializerScopeTests(SimpleTestCase):
    def test_no_field_keeps_a_site_scoped_query(self):
        get_resolver().url_patterns    # loads every view, and with them every serializer
        kept = [
            f"{cls.__module__}.{cls.__name__}.{name}"
            for cls in _subclasses(serializers.Serializer)
            for name, field in getattr(cls, "_declared_fields", {}).items()
            if isinstance(query := getattr(field, "queryset", None), QuerySet)
            and isinstance(query.model._default_manager, SiteScopedManager)
        ]
        self.assertEqual(kept, [])
