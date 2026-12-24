"""Wizard definitions and the record of what one created.

A wizard is a reusable questionnaire plus a YAML template. The engine in
``render.py`` turns answers plus template into the payload of one editor
(task definition, automation, update policy, app rule); the editor path then
owns validation and persistence, so a wizard-created object is the same kind
of row the editor writes by hand.
"""
from django.conf import settings
from django.db import models


class Wizard(models.Model):
    """A reusable steps + template pair. Global, like task definitions."""

    class Target(models.TextChoices):
        #: A playbook and what runs it, as the builder makes them (plans.py).
        PLAN = "plan", "Playbook and what runs it"
        TASK = "task", "Task definition"
        AUTOMATION = "automation", "Automation"
        UPDATE_POLICY = "update_policy", "Update policy"
        APP_RULE = "app_rule", "App rule"

    name = models.CharField(max_length=120)
    slug = models.SlugField(max_length=120, unique=True)
    description = models.TextField(blank=True)
    icon = models.CharField(max_length=64, blank=True)
    target = models.CharField(max_length=20, choices=Target.choices)
    #: The question list (apps.wizards.steps.validate_steps is the contract).
    steps = models.JSONField(default=list, blank=True)
    #: The YAML template body; rendered by apps.wizards.render.
    template = models.TextField(blank=True)
    #: Shipped with the install: read-only, copy by importing a new wizard.
    builtin = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="wizards")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    #: Bumped on every save of an existing row; a WizardRun records the one it
    #: was created under, so editing a wizard never rewrites history.
    version = models.PositiveIntegerField(default=1)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        updating = not self._state.adding
        if updating:
            self.version = models.F("version") + 1
        super().save(*args, **kwargs)
        if updating:
            self.version = Wizard.objects.filter(pk=self.pk).values_list(
                "version", flat=True).get()


class WizardRun(models.Model):
    """One wizard create: who answered what, under which version, what it made.

    ``answers`` is stored as submitted — picker answers are ids/names only, so
    a run can never hold a credential secret (test_api guards this).
    """

    class Status(models.TextChoices):
        CREATED = "created", "Created"
        FAILED = "failed", "Failed"

    wizard = models.ForeignKey(Wizard, on_delete=models.CASCADE, related_name="runs")
    wizard_version = models.PositiveIntegerField()
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                             related_name="wizard_runs")
    answers = models.JSONField(default=dict)
    created_type = models.CharField(max_length=20, blank=True)
    created_id = models.CharField(max_length=64, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.CREATED)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.wizard_id} by {self.user_id}: {self.status}"
