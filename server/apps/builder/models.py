"""What somebody is still putting together. Nothing here runs: switching a draft
on makes real tasks, a playbook and whatever runs it (make.py), and removes it."""

import uuid

from django.conf import settings
from django.db import models


class Draft(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: A draft is its writer's own until it is switched on.
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                              related_name="builder_drafts")
    name = models.CharField(max_length=120, blank=True, default="")
    #: As serializers.PlanSerializer describes it, though it may be half finished.
    plan = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-updated_at",)

    def __str__(self) -> str:
        return self.name or "Unnamed draft"
