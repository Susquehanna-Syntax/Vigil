"""Which machines something applies to, chosen the same way everywhere.

A model that inherits ``Targeted`` can point at every machine, one site, the
machines with one of some tags, or machines picked by hand. All but the last take
in machines that join later. ``TargetSerializerMixin`` checks the same fields in
a request, and ``static/js/vigil-target.js`` is the control that fills them in.

Who may aim at what is the caller's to check: ``covers`` knows no users.
"""

from __future__ import annotations

import uuid

from django.db import models
from rest_framework import serializers

from vigil import scoping

MAX_TAGS = 50
MAX_HOSTS = 5000


class Targeted(models.Model):
    class Target(models.TextChoices):
        ALL = "all", "Every machine"
        SITE = "site", "One site"
        TAGS = "tags", "Machines with a tag"
        HOSTS = "hosts", "Machines picked by hand"

    target = models.CharField(max_length=8, choices=Target.choices, default=Target.TAGS)
    #: A plain column: the sites themselves live in the Business app.
    target_site = models.UUIDField(null=True, blank=True)
    target_tags = models.JSONField(default=list, blank=True)
    #: Ids as text. A machine that is gone simply never matches.
    target_hosts = models.JSONField(default=list, blank=True)

    class Meta:
        abstract = True

    def covers(self, host) -> bool:
        """Whether *host* is one of the chosen machines. A choice that names nothing covers nothing."""
        if self.target == self.Target.ALL:
            return True
        if self.target == self.Target.SITE:
            return self.target_site is not None and scoping.site_id_of(host) == self.target_site
        if self.target == self.Target.TAGS:
            wanted = {str(tag).lower() for tag in self.target_tags}
            return any(str(tag).lower() in wanted for tag in host.tags or [])
        return str(host.pk) in self.target_hosts

    def target_text(self) -> str:
        """The choice in a few words, for the audit log."""
        if self.target == self.Target.SITE:
            return f"site {self.target_site}"
        if self.target == self.Target.TAGS:
            return "tagged " + ", ".join(self.target_tags)
        if self.target == self.Target.HOSTS:
            return f"{len(self.target_hosts)} picked"
        return "every machine"


class TargetSerializerMixin(serializers.Serializer):
    target_tags = serializers.ListField(child=serializers.CharField(max_length=120),
                                        required=False, max_length=MAX_TAGS)
    target_hosts = serializers.ListField(child=serializers.UUIDField(), required=False,
                                         max_length=MAX_HOSTS)

    #: What each choice has to name, and how to ask for it.
    _NEEDS = {"site": ("target_site", "Choose a site."),  # noqa: RUF012
              "tags": ("target_tags", "Choose at least one tag."),
              "hosts": ("target_hosts", "Choose at least one machine.")}

    def validate_target_hosts(self, value):
        return sorted({str(uuid.UUID(str(one))) for one in value})

    def validate(self, data):
        data = super().validate(data)

        def chosen(name):
            return data[name] if name in data else getattr(self.instance, name, None)

        target = chosen("target") or self.Meta.model._meta.get_field("target").default
        if target in self._NEEDS:
            field, message = self._NEEDS[target]
            if not chosen(field):
                raise serializers.ValidationError({field: message})
        return data


TARGET_FIELDS = ("target", "target_site", "target_tags", "target_hosts")


def aimed_hosts(aim, site_id=None):
    """The managed hosts *aim* takes in now: anything with the four target fields.
    With *site_id* it never leaves that site."""
    from apps.policies.drift import hosts_of_site, hosts_with_tags, managed_hosts

    Target = Targeted.Target
    hosts = managed_hosts()
    if site_id:
        hosts = hosts_of_site(hosts, site_id)
    if aim.target == Target.SITE:
        hosts = hosts_of_site(hosts, aim.target_site)
    elif aim.target == Target.TAGS:
        hosts = hosts_with_tags(hosts, aim.target_tags)
    elif aim.target == Target.HOSTS:
        hosts = hosts.filter(pk__in=aim.target_hosts)
    return hosts.distinct().order_by("hostname")
