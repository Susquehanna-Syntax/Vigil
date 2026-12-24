"""OpenAPI shapes for the wizard endpoints.

Purely documentation types: the views build their JSON by hand, and these
serializers are what makes the generated schema carry real types instead of
free-form objects. Nothing here validates or renders.
"""
from rest_framework import serializers

from apps.builder.serializers import PlanSerializer

from .models import Wizard


class WizardSerializer(serializers.Serializer):
    """One wizard row, the shape every wizard endpoint returns."""

    id = serializers.IntegerField()
    name = serializers.CharField()
    slug = serializers.CharField()
    description = serializers.CharField()
    icon = serializers.CharField()
    target = serializers.CharField()
    enabled = serializers.BooleanField()
    builtin = serializers.BooleanField(
        help_text="Read-only here: shipped wizards change by release, not by API edit.")
    can_run = serializers.BooleanField(
        help_text="Whether the caller may answer it: enabled, and their role may make its target.")
    version = serializers.IntegerField(
        help_text="Bumped on every save of an existing row; a WizardRun pins the one it used.")
    steps = serializers.ListField(child=serializers.DictField())
    template = serializers.CharField()
    created_by = serializers.CharField(allow_null=True)
    updated_at = serializers.DateTimeField(allow_null=True)


class WizardListSerializer(serializers.Serializer):
    results = WizardSerializer(many=True)


class WizardWriteSerializer(serializers.Serializer):
    """Authoring body for POST/PUT/import.

    PUT keeps whatever a key omits; ``steps`` and ``template`` are checked
    against the ``apps.wizards.steps`` and ``apps.wizards.render`` contracts,
    and problems come back as 400 ``errors`` naming a JSON path.
    """

    name = serializers.CharField(required=False)
    slug = serializers.CharField(required=False, help_text="Defaults to the slugified name.")
    description = serializers.CharField(required=False, allow_blank=True)
    icon = serializers.CharField(required=False, allow_blank=True)
    target = serializers.CharField(
        required=False, help_text="One of: " + ", ".join(Wizard.Target.values) + ".")
    steps = serializers.ListField(child=serializers.DictField(), required=False)
    template = serializers.CharField(required=False, allow_blank=True)
    enabled = serializers.BooleanField(required=False)


class WizardImportSerializer(serializers.Serializer):
    yaml = serializers.CharField(
        help_text="A document produced by GET /wizards/{id}/export/. A `builtin` key is dropped.")


class WizardFromPlanSerializer(serializers.Serializer):
    """A builder plan to turn into a wizard, and which of its parts to ask for."""

    plan = PlanSerializer()
    ask = serializers.ListField(
        child=serializers.CharField(max_length=120), default=list, max_length=200,
        help_text="'<step>.<field>' for a field of a step, counted from 0, or machines, when or clock.")
    name = serializers.CharField(max_length=120)
    description = serializers.CharField(required=False, allow_blank=True, max_length=2000, default="")


class WizardPreviewRequestSerializer(serializers.Serializer):
    """Raw answers keyed by field id — the same mapping that is stored on the
    WizardRun, never the rendered values."""

    answers = serializers.DictField(required=False)


class WizardCreateRequestSerializer(WizardPreviewRequestSerializer):
    totp = serializers.CharField(
        required=False,
        help_text="Only read by the target editor's own gate, for payloads that turn on "
                  "high-risk execution.")


class WizardTryRequestSerializer(serializers.Serializer):
    """A definition as the builder holds it, before any save. It is checked and
    rendered exactly as a saved wizard would be; nothing is stored."""

    target = serializers.CharField(
        help_text="One of: " + ", ".join(Wizard.Target.values) + ".")
    steps = serializers.ListField(child=serializers.DictField())
    template = serializers.CharField(required=False, allow_blank=True)
    answers = serializers.DictField(required=False)


class WizardPreviewSerializer(serializers.Serializer):
    """The rendered document plus what the target editor would object to.

    An empty ``errors`` list means "create would work"; nothing is saved.
    """

    object = serializers.DictField()
    yaml = serializers.CharField(help_text="The same document as YAML, for reading.")
    errors = serializers.ListField(child=serializers.CharField())
    needs_code = serializers.BooleanField(help_text="Whether creating it takes a two-factor code.")
    hosts = serializers.IntegerField(
        allow_null=True, help_text="For a plan: how many machines it reaches now. Null for the rest.")


class WizardErrorsSerializer(serializers.Serializer):
    errors = serializers.ListField(child=serializers.CharField())


class WizardRefusalSerializer(serializers.Serializer):
    """A 400 from wizard authoring. ``errors`` lists problems with the submitted
    document; ``error`` names a conflict with the stored set (a taken slug) —
    a half-built document never hides behind a collision, so the two are
    mutually exclusive."""

    errors = serializers.ListField(child=serializers.CharField(), required=False)
    error = serializers.CharField(required=False)


class WizardErrorSerializer(serializers.Serializer):
    error = serializers.CharField()


class WizardDetailSerializer(serializers.Serializer):
    """Pass-through refusals: the target editor's own ``detail`` bodies,
    including the high-risk TOTP ask, and DRF's not-found."""

    detail = serializers.CharField()
    needs_totp = serializers.BooleanField(required=False)


class WizardRunSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    wizard = serializers.IntegerField()
    wizard_version = serializers.IntegerField()
    status = serializers.CharField()
    created_type = serializers.CharField()
    created_id = serializers.CharField()
    answers = serializers.DictField()
    user = serializers.CharField()


class WizardCreateResponseSerializer(serializers.Serializer):
    run = WizardRunSerializer()
    created = serializers.DictField(
        help_text="The target editor's own row for the object it just wrote: a task "
                  "definition, automation, update policy, or app rule.")
