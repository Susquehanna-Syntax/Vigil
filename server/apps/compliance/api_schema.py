"""OpenAPI shapes of the compliance endpoints.

Documentation only, as in ``apps.policies``: the views build their responses by
hand and these serializers describe what they return so the schema has real
types. Nothing validates or renders through them.
"""
from rest_framework import serializers


class ComplianceErrorResponse(serializers.Serializer):
    error = serializers.CharField()


class ComplianceScanRowSerializer(serializers.Serializer):
    """One stored scan, as ``scan_list`` and ``host_compliance`` print it."""

    id = serializers.UUIDField()
    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    profile = serializers.CharField(allow_null=True,
                                    help_text="The profile row's name, or null "
                                              "when the scan matched none.")
    profile_ref = serializers.CharField(help_text="The benchmark the agent said it evaluated.")
    os = serializers.CharField()
    started_at = serializers.DateTimeField(allow_null=True)
    finished_at = serializers.DateTimeField(allow_null=True)
    score = serializers.FloatField(allow_null=True,
                                   help_text="passed / (passed + failed) over the rules "
                                             "an active exception does not cover; null "
                                             "when the scan assessed nothing.")
    counts = serializers.DictField(child=serializers.IntegerField())
    excepted_count = serializers.IntegerField()
    omitted_rules = serializers.IntegerField()
    requested_by = serializers.CharField(allow_blank=True, allow_null=True)
    requested_via_schedule = serializers.BooleanField()


class ComplianceScanListSerializer(serializers.Serializer):
    scans = ComplianceScanRowSerializer(many=True)


class ComplianceScanCreateResponseSerializer(serializers.Serializer):
    """What "Scan now" answers with: the queued task, and nothing more."""

    host_id = serializers.UUIDField()
    task_id = serializers.UUIDField()
    action = serializers.CharField()
    profile = serializers.CharField()
    hostname = serializers.CharField()


class ComplianceHostRowSerializer(serializers.Serializer):
    """One host's compliance position, worst-first (``fleet_compliance``).

    Named ``…HostRow…`` rather than ``…Host…`` on purpose: the Business edition
    ships its own ``ComplianceHostSerializer`` for the PDF report, and
    drf-spectacular warns — loudly, against this app in the schema ratchet — when
    two components claim one schema name in one document.
    """

    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    os = serializers.CharField()
    score = serializers.FloatField(allow_null=True)
    counts = serializers.DictField(child=serializers.IntegerField())
    failed = serializers.IntegerField()
    excepted_count = serializers.IntegerField()
    scanned_at = serializers.DateTimeField(allow_null=True)
    #: Why this host cannot be scanned now ("needs agent 2027.1"), or null.
    refusal = serializers.CharField(allow_null=True)


class ComplianceFleetSerializer(serializers.Serializer):
    """The average, and every host with its newest scan or without one."""

    average_score = serializers.FloatField(allow_null=True)
    scanned_hosts = serializers.IntegerField()
    host_count = serializers.IntegerField()
    hosts = ComplianceHostRowSerializer(many=True)


class ComplianceRuleRowSerializer(serializers.Serializer):
    rule_id = serializers.CharField()
    title = serializers.CharField(allow_blank=True)
    severity = serializers.CharField()
    failed = serializers.IntegerField(help_text="On how many hosts it fails and is not excused")
    excepted = serializers.IntegerField(help_text="On how many it fails and is excused")
    passed = serializers.IntegerField(required=False, help_text="On how many it passes. Only with `all`")
    unchecked = serializers.IntegerField(
        required=False, help_text="On how many it was not checked, or does not apply. Only with `all`")


class ComplianceRuleListSerializer(serializers.Serializer):
    rules = ComplianceRuleRowSerializer(many=True)
    scanned_hosts = serializers.IntegerField()


class ComplianceRuleHostSerializer(serializers.Serializer):
    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    os = serializers.CharField(allow_blank=True)
    result = serializers.CharField(help_text="pass, fail, notchecked, notapplicable or error")
    excepted = serializers.BooleanField()


class ComplianceRuleHostsSerializer(serializers.Serializer):
    rule_id = serializers.CharField()
    title = serializers.CharField(allow_blank=True)
    severity = serializers.CharField(allow_blank=True)
    hosts = ComplianceRuleHostSerializer(many=True)


class ComplianceScanManySerializer(serializers.Serializer):
    hosts = serializers.ListField(child=serializers.UUIDField())
    totp = serializers.CharField()


class ComplianceScanSkippedSerializer(serializers.Serializer):
    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    reason = serializers.CharField()


class ComplianceScanManyResponseSerializer(serializers.Serializer):
    started = serializers.IntegerField()
    skipped = ComplianceScanSkippedSerializer(many=True)


class ComplianceDetailSerializer(serializers.Serializer):
    """One host's latest scan, its failed rules, and what covers them."""

    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    os = serializers.CharField()
    #: The newest stored scan, or null when this host has never been scanned.
    scan = ComplianceScanRowSerializer(allow_null=True)
    features = serializers.ListField(child=serializers.CharField())
    #: What a scan would need from this host right now; null when nothing does.
    refusal = serializers.CharField(allow_null=True)
    rules = serializers.ListField(child=serializers.DictField())
    exceptions = serializers.ListField(child=serializers.DictField())


class ComplianceExceptionSerializer(serializers.Serializer):
    """One exception row as the API prints it."""

    id = serializers.UUIDField()
    rule_id = serializers.CharField()
    os = serializers.CharField()
    host = serializers.CharField(allow_null=True)
    hostname = serializers.CharField(allow_blank=True)
    tags = serializers.ListField(child=serializers.CharField())
    reason = serializers.CharField()
    expires_at = serializers.DateTimeField()
    active = serializers.BooleanField()
    created_by = serializers.CharField(allow_blank=True, allow_null=True)
    created_at = serializers.DateTimeField()


class ComplianceExceptionListSerializer(serializers.Serializer):
    exceptions = ComplianceExceptionSerializer(many=True)


class ComplianceExceptionWriteSerializer(serializers.Serializer):
    """Body of ``POST /api/v1/compliance/exceptions/``.

    An exception covers hosts or tags; the view refuses one that names neither
    or both, and one without a reason — an exception without a reason is not an
    exception, it is a silence.
    """

    rule_id = serializers.CharField()
    hosts = serializers.ListField(child=serializers.UUIDField(), required=False,
                                  help_text="One exception is made for each")
    tags = serializers.ListField(child=serializers.CharField(), required=False)
    os = serializers.CharField(required=False, allow_blank=True)
    reason = serializers.CharField()
    expires_at = serializers.DateTimeField(
        help_text="When the rule starts counting again. Within two years.")
