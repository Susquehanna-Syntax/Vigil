"""The compliance report's serialisable envelope (cis.2d item 4).

Documentation only, as in ``apps.compliance.api_schema``: :func:`report_data`
builds the payload by hand and these serializers describe what it returns so a
reader of /api/docs/ can tell what the export contains without opening the code.
Nothing validates or renders through them.
"""
from rest_framework import serializers


class ComplianceTopRuleSerializer(serializers.Serializer):
    """One failing rule as the report prints it."""

    rule_id = serializers.CharField()
    title = serializers.CharField()
    severity = serializers.CharField()


class ComplianceReportHostSerializer(serializers.Serializer):
    """One benchmarked host: its stored score, not one the export recomputed."""

    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    os = serializers.CharField(help_text="``linux`` / ``windows`` / ``macos``, "
                                         "or empty when the agent never said.")
    site = serializers.CharField(help_text="The owning site's name, empty when the "
                                           "install has no sites of its own.")
    profile = serializers.CharField(help_text="The profile row's name.")
    profile_ref = serializers.CharField(help_text="The benchmark the agent said it evaluated.")
    score = serializers.FloatField(allow_null=True,
                                   help_text="passed / (passed + failed), as stored; "
                                             "null when nothing was assessed.")
    failed = serializers.IntegerField()
    passed = serializers.IntegerField()
    counts = serializers.DictField(child=serializers.IntegerField())
    excepted_count = serializers.IntegerField()
    omitted_rules = serializers.IntegerField()
    scanned_at = serializers.CharField(allow_null=True)
    top_rules = ComplianceTopRuleSerializer(many=True,
                                            help_text="Failed rules, worst severity "
                                                      "first — the ones to fix.")


class ComplianceReportSiteSerializer(serializers.Serializer):
    """One site's group on the printable sheet."""

    name = serializers.CharField()
    hosts = ComplianceReportHostSerializer(many=True)


class ComplianceReportExceptionSerializer(serializers.Serializer):
    """An exception in force, with the day it stops covering."""

    id = serializers.UUIDField()
    rule_id = serializers.CharField()
    os = serializers.CharField()
    host = serializers.UUIDField(allow_null=True)
    hostname = serializers.CharField()
    tags = serializers.ListField(child=serializers.CharField())
    reason = serializers.CharField()
    expires_at = serializers.CharField(allow_null=True)
    expires = serializers.CharField(help_text="The date part of ``expires_at``: what "
                                              "a printed sheet and a spreadsheet want.")
    active = serializers.BooleanField()
    created_by = serializers.CharField(allow_null=True)
    created_at = serializers.CharField(allow_null=True)
    site = serializers.CharField(help_text="The site heading a host-scoped grant "
                                           "prints under; empty for any exception that "
                                           "covers no single host the report lists — a "
                                           "tag-scoped one, or a host that has not been "
                                           "benchmarked and so has no group of its own.")


class ComplianceReportSerializer(serializers.Serializer):
    """:func:`apps.compliance.reports.report_data` — page, CSV and sheet alike."""

    generated_at = serializers.DateTimeField()
    hosts = ComplianceReportHostSerializer(many=True)
    sites = ComplianceReportSiteSerializer(many=True)
    exceptions = ComplianceReportExceptionSerializer(many=True)
    average_score = serializers.FloatField(allow_null=True)
    percent = serializers.CharField(help_text="``average_score`` as a printable "
                                              "percentage; empty with nothing to average.")
    scanned_hosts = serializers.IntegerField()
    host_count = serializers.IntegerField()
    unscanned_count = serializers.IntegerField()
