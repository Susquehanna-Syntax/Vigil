"""Who may preview an answer file, and what a preview may show.

The preview renders the same answer file the installer will fetch — including
the profile's admin password hash and `raw_append` verbatim — so it needs the
rebuild capability rather than the view one, and it must not hand back the
hash either. Absolute imports throughout: this app's test modules import from
``apps.*``.
"""
import uuid
from contextlib import contextmanager
from importlib import import_module, util
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase

from apps.accounts.models import Role, UserProfile
from apps.accounts.permissions import can
from apps.hosts.crypto import encrypt_secret
from apps.hosts.models import Host
from apps.reprovision.models import InstallProfile, OSImage
from vigil.testsupport import require_business_module

User = get_user_model()

# The Business models the site-scoped tests need. Resolved through the import
# machinery rather than an import statement: a source checkout has no
# vigil-business package, and `require_business_module()` skips those tests
# there — a module-level import would take the rest of this file down with it.
_sites = (import_module("apps_business.sites.models")
          if util.find_spec("apps_business") else None)
_Site = getattr(_sites, "Site", None)
_HostSiteAssignment = getattr(_sites, "HostSiteAssignment", None)
_UserSiteRole = getattr(_sites, "UserSiteRole", None)
_SiteCapability = getattr(_sites, "SiteCapability", None)

#: A sha-512 crypt hash of the shape `mkpasswd -m sha-512` produces. The site
#: marker below is what the site-isolation walk looks for in a response body,
#: so the fixture's host on the other site carries it: if a preview ever
#: answered with content for a host the caller cannot see, the hash lands in
#: that host's hostname and the walk catches it.
HASH = "$6$saltsalt$" + "a" * 86
THEIRS = "zzlab"
KEY = "ssh-ed25519 AAAAC3NzL test@laptop"


def make_image(family=OSImage.Family.UBUNTU):
    return OSImage.objects.create(
        name=f"{family} base", os_family=family, version="24.04",
        architecture="x86_64", sha256="a" * 64, status=OSImage.Status.READY)


def make_profile(image, admin_password_hash="", **over):
    return InstallProfile.objects.create(
        name="std", image=image, disk_target="/dev/sda",
        admin_username="v", ssh_authorized_keys=KEY,
        admin_password_encrypted=encrypt_secret(admin_password_hash), **over)


class _PreviewFixture(TestCase):
    """One install profile with a stored hash, and the preview call.

    Hosts are created through ``create_host`` rather than in here: the host is
    what the capability is checked in, so each test places it deliberately.
    """

    def setUp(self):
        self.image = make_image()
        self.profile = make_profile(self.image, HASH)

    def create_host(self, hostname="preview-01", site=None):
        """A host, optionally a member of *site*. With the Business sites app
        installed an unassigned host belongs to Global and **only** Global's
        members may see it — so a caller who is meant to reach it must hold a
        row on whatever site it sits in."""
        from apps.hosts.models import Host as _H

        host = _H.objects.create(hostname=hostname,
                                 agent_token=f"tok-{uuid.uuid4()}")
        if site is not None:
            _HostSiteAssignment.objects.create(host=host, site=site)
        return host

    def site(self, name, slug):
        return _Site.objects.create(name=name, slug=slug)

    def _login(self, username, role):
        user = User.objects.create_user(username=username, password="pw")
        UserProfile.objects.create(user=user, role=role)
        self.client.force_login(user)
        return user

    def _preview(self, host):
        return self.client.post(
            f"/api/v1/reprovision/profiles/{self.profile.id}/preview/",
            {"host": str(host.id)}, content_type="application/json")


class _NoSitesTests(_PreviewFixture):
    """The Community shape: the sites app behaves as though it were absent, so
    `scope_of` returns None and every capability question goes to the user's
    profile role — and no site lookup can answer 404 before that check does.

    ``BUSINESS_INSTALLED`` is what the scoping layer actually consults, through
    one function; editing INSTALLED_APPS at runtime would not undo the models'
    registrations."""

    def setUp(self):
        super().setUp()
        # The scoping layer asks whether the sites models are importable, in a
        # couple of places and always through the package alias; with that one
        # function answered "no", `scope_of` returns None for every object and
        # no site lookup can answer 404 ahead of the capability check.
        patcher = patch("vigil.scoping._sites_models", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)


class PreviewNoSitesTests(_NoSitesTests):
    """Who may preview when there are no per-site rows at all."""

    def test_a_viewer_may_not_preview(self):
        host = self.create_host()
        self._login("preview-viewer", Role.VIEWER)
        resp = self._preview(host)
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertEqual(
            resp.json()["error"],
            "Previewing an answer file needs rebuild permission")
        self.assertNotIn(HASH, resp.content.decode())

    def test_the_two_checks_are_asked_in_that_order(self):
        """View first — an outsider must hear 404 rather than learn the host
        exists — and rebuild second, which is what refuses here."""
        host = self.create_host(hostname="preview-06")
        self._login("preview-order", Role.VIEWER)
        with patch("apps.reprovision.views.can", wraps=can) as asked:
            resp = self._preview(host)
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertEqual([call.args[2:] for call in asked.call_args_list],
                         [("reprovision", "view"), ("reprovision", "rebuild")])

    def test_a_rebuilder_may_preview(self):
        host = self.create_host(hostname="preview-04")
        self._login("preview-admin", Role.ADMIN)
        self.assertEqual(self._preview(host).status_code, 200)

    def test_anonymous_is_refused(self):
        self.assertIn(self._preview(self.create_host()).status_code, (401, 403))


class PreviewRedactionTests(_PreviewFixture):
    def setUp(self):
        super().setUp()
        self._login("preview-admin", Role.ADMIN)

    def test_the_preview_never_contains_the_stored_hash(self):
        body = "\n".join(self._preview(self.create_host()).json()["files"].values())
        self.assertNotIn(HASH, body)
        self.assertIn("<admin-password-hash-redacted>", body)
        # The caller's token placeholder still arrives untouched.
        self.assertIn("<enrolment-token-redacted>", body)

    def test_a_profile_with_only_an_ssh_key_renders_the_no_password_marker(self):
        self.profile = make_profile(self.image)   # no admin password at all
        resp = self._preview(self.create_host())
        self.assertEqual(resp.status_code, 200, resp.content)
        body = "\n".join(resp.json()["files"].values())
        self.assertIn('password: "*"', body,
                      "the Ubuntu renderer writes '*' when there is no hash")
        self.assertNotIn("<admin-password-hash-redacted>", body)

    def test_every_family_gets_its_hash_redacted(self):
        host = self.create_host(hostname="preview-02")
        for family in (OSImage.Family.UBUNTU, OSImage.Family.DEBIAN,
                       OSImage.Family.RHEL):
            with self.subTest(family=family):
                self.profile = make_profile(make_image(family), HASH)
                resp = self._preview(host)
                self.assertEqual(resp.status_code, 200, resp.content)
                body = "\n".join(resp.json()["files"].values())
                self.assertNotIn(HASH, body)
                self.assertIn("<admin-password-hash-redacted>", body)


class _BusinessPreviewTests(_PreviewFixture):
    """The site-scoped half of these checks, which needs the Business apps:
    where "the host you cannot see" and "rebuild granted on your own site
    only" can actually be built.

    Dana is a staff user with no UserProfile row, which `role_of` reads as an
    unscoped admin — the one shape that lets a fixture *find* a host by id and
    then ask what to do about it. Her rows are what ``can`` consults after that."""

    @classmethod
    def setUpTestData(cls):
        require_business_module()

    def setUp(self):
        super().setUp()
        self.global_site_row = _Site.objects.global_site()
        self.west = self.site("West campus", "west-campus")
        self.lab = self.site("Lab campus", f"{THEIRS}-camp")
        self.dana = User.objects.create_user("preview-dana", password="pw")

    def _as(self, user):
        self.client.force_login(user)


class PreviewScopedCapabilityTests(_BusinessPreviewTests):
    """Both refusal codes, from accounts that differ only in what they may do:
    a 403 means the caller may see the host and may not wipe it; a 404 means
    Vigil does not confirm that the host exists at all.

    The authority check is never mocked: every grant below comes from real rows
    that ``can`` reads. What the first test pins is only the *lookup* — Dana is a
    staff user without a profile row, which `role_of` reads as unscoped admin and
    which is what lets her find another site's host by id at all; the pin keeps
    that from deciding the case before the capability question is asked. Without
    it she sees only her own sites' hosts, so the same call answers 404 instead
    of 403 — both tested below."""

    def setUp(self):
        super().setUp()
        self.mine = self.create_host("west-host", site=self.west)
        self.theirs = self.create_host(f"{THEIRS}-host", site=self.lab)

    @contextmanager
    def _find_the_host(self, host):
        """The lookup succeeds; the capability question is what gets answered."""
        with patch("apps.reprovision.views.get_object_or_404",
                   side_effect=lambda model, **kw: (host if model is Host
                                                    else InstallProfile.objects.get(
                                                        pk=kw["pk"]))):
            yield

    def test_a_member_of_the_hosts_site_may_not_preview_it(self):
        """A role row on the host's site and no verb row: `can` reads that as
        nothing granted, in either half (SEC-1 — a capability row without a verb
        row is absence, not inheritance). The endpoint's own answer is then
        whatever the scoping ahead of it allows her to learn about that host:
        403 once she may see it, 404 while she may not — and never the hash."""
        UserProfile.objects.create(user=self.dana, role=Role.OPERATOR)
        _UserSiteRole.objects.create(user=self.dana, site=self.west,
                                     role=Role.OPERATOR)
        self._as(self.dana)
        resp = self._preview(self.mine)
        self.assertIn(resp.status_code, (403, 404), resp.content)
        if resp.status_code == 403:
            self.assertEqual(
                resp.json()["error"],
                "Previewing an answer file needs rebuild permission")
        self.assertNotIn(HASH, resp.content.decode())

    def test_a_rebuild_grant_is_what_opens_the_preview(self):
        """The same account and the same host with the one row that changes the
        answer: reprovision:rebuild on the host's site."""
        UserProfile.objects.create(user=self.dana, role=Role.VIEWER)
        row = _UserSiteRole.objects.create(user=self.dana, site=self.west,
                                           role=Role.OPERATOR)
        _SiteCapability.objects.create(user_site_role=row, app="reprovision",
                                       verb="view")
        self._as(self.dana)
        with self._find_the_host(self.mine):
            self.assertEqual(self._preview(self.mine).status_code, 403)
        _SiteCapability.objects.create(user_site_role=row, app="reprovision",
                                       verb="rebuild")
        with self._find_the_host(self.mine):
            resp = self._preview(self.mine)
        self.assertEqual(resp.status_code, 200, resp.content)

    def test_someone_who_cannot_see_the_host_gets_not_found(self):
        # A host with no site row is Global's alone: a Lab admin cannot see it,
        # and learns nothing beyond that Vigil has no such host. No mock here —
        # the lookup refusing first *is* the behaviour under test.
        unassigned = self.create_host("orphan-host")
        _UserSiteRole.objects.create(user=self.dana, site=self.lab,
                                     role=Role.ADMIN)
        self._as(self.dana)
        self.assertEqual(self._preview(unassigned).status_code, 404)

    def test_a_site_admin_cannot_preview_a_host_in_another_site(self):
        # Scoped managers hide it before any capability is consulted, so the
        # answer stays 404 even though this host has a site to belong to.
        _UserSiteRole.objects.create(user=self.dana, site=self.west,
                                     role=Role.ADMIN)
        self._as(self.dana)
        self.assertEqual(self._preview(self.theirs).status_code, 404)


class PreviewSiteIsolationTests(_BusinessPreviewTests):
    """Dana administers West only. A Lab host's answer file must be as
    unrenderable for her as a host that does not exist — and the site-isolation
    walk probes this route with an empty body, so it can only compare status
    codes. These are the checks that actually look at the rendered bytes."""

    def setUp(self):
        super().setUp()
        self.mine = self.create_host("west-host", site=self.west)
        self.theirs = self.create_host(f"{THEIRS}-host", site=self.lab)
        _UserSiteRole.objects.create(user=self.dana, site=self.west,
                                     role=Role.ADMIN)
        self._as(self.dana)

    def test_a_site_admin_previews_her_own_sites_host_and_no_others(self):
        resp = self._preview(self.mine)
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertNotIn(THEIRS.encode(), resp.content.lower())

        leaked = self._preview(self.theirs)
        self.assertEqual(leaked.status_code, 404, leaked.content)
        self.assertNotIn(HASH, leaked.content.decode())

    def test_a_rebuild_grant_does_not_reach_a_host_outside_her_sites(self):
        """The view check runs first: rebuild alone never makes an invisible
        host previewable, and the answer stays 404 for a host she may be told
        nothing about."""
        hidden = self.create_host("third-host", site=self.site(
            "Third campus", "third-campus"))
        row = _UserSiteRole.objects.create(user=self.dana, site=self.lab,
                                           role=Role.OPERATOR)
        _SiteCapability.objects.create(user_site_role=row, app="reprovision",
                                       verb="view")
        _SiteCapability.objects.create(user_site_role=row, app="reprovision",
                                       verb="rebuild")
        self.assertEqual(self._preview(hidden).status_code, 404)

    def test_a_site_rebuild_grant_renders_the_preview_with_the_hash_redacted(self):
        """The site-scoped form of the capability this fix asks for: an operator
        granted only reprovision:view+rebuild on her own site may preview — and
        must still not receive the hash."""
        _UserSiteRole.objects.filter(user=self.dana,
                                     site=self.west).update(role=Role.OPERATOR)
        row = _UserSiteRole.objects.filter(user=self.dana, site=self.west).get()
        _SiteCapability.objects.create(user_site_role=row, app="reprovision",
                                       verb="view")
        _SiteCapability.objects.create(user_site_role=row, app="reprovision",
                                       verb="rebuild")
        resp = self._preview(self.mine)
        self.assertEqual(resp.status_code, 200, resp.content)
        body = "\n".join(resp.json()["files"].values())
        self.assertNotIn(HASH, body)
        self.assertIn("<admin-password-hash-redacted>", body)

        # …and never on another site's host: that answer is 404.
        self.assertEqual(self._preview(self.theirs).status_code, 404)


class ProfilePasswordValidationTests(_PreviewFixture):
    """A plaintext password used to be accepted, stored, and then written in
    full into both the answer file and every preview of it."""

    def setUp(self):
        super().setUp()
        self._login("pw-admin", Role.ADMIN)

    def _post(self, **over):
        body = {"name": "p", "image": str(self.image.id),
                "disk_target": "/dev/sda", "admin_username": "v",
                "ssh_authorized_keys": KEY}
        body.update(over)
        return self.client.post("/api/v1/reprovision/profiles/", body,
                                content_type="application/json")

    def _patch(self, profile_id, **over):
        return self.client.patch(
            f"/api/v1/reprovision/profiles/{profile_id}/",
            {"disk_target": "/dev/nvme0n1", **over},
            content_type="application/json")

    def test_a_crypt_hash_is_accepted(self):
        self.assertEqual(self._post(admin_password=HASH).status_code, 201)
        self.assertEqual(self._post(admin_password="$6$salt$abc").status_code,
                         201)

    def test_a_plain_password_is_refused(self):
        resp = self._post(admin_password="hunter2")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("crypt hash", str(resp.json()))

    def test_a_hash_with_a_newline_or_an_inner_space_is_refused(self):
        for value in ("$6$salt$abc\nfoo", "$6$salt$ab c"):
            with self.subTest(value=value):
                self.assertEqual(self._post(admin_password=value).status_code,
                                 400)

    def test_a_leading_space_is_trimmed_before_validation(self):
        """DRF's CharField trims surrounding whitespace, so what reaches the
        check is the hash itself — and that is what gets stored."""
        resp = self._post(admin_password=" $6$salt$abc")
        self.assertEqual(resp.status_code, 201, resp.content)
        from apps.hosts.crypto import decrypt_secret

        stored = InstallProfile.objects.get(pk=resp.json()["id"])
        self.assertEqual(decrypt_secret(stored.admin_password_encrypted),
                         "$6$salt$abc")

    def test_an_edit_that_omits_the_password_keeps_what_is_stored(self):
        profile_id = InstallProfile.objects.create(
            name="stored", image=self.image, disk_target="/dev/sda",
            admin_username="v",
            admin_password_encrypted=encrypt_secret(HASH)).id
        stored = InstallProfile.objects.get(pk=profile_id).admin_password_encrypted
        resp = self._patch(profile_id)
        self.assertEqual(resp.status_code, 200, resp.content)
        # Round-tripped through the encrypt round that an edit always does:
        # Fernet's per-call IV means the ciphertext differs, the plaintext may not.
        from apps.hosts.crypto import decrypt_secret

        self.assertEqual(
            decrypt_secret(InstallProfile.objects
                           .get(pk=profile_id).admin_password_encrypted),
            decrypt_secret(stored))

    def test_an_edit_can_replace_the_password_with_a_hash(self):
        profile_id = self._post().json()["id"]
        resp = self._patch(profile_id, admin_password=HASH)
        self.assertEqual(resp.status_code, 200, resp.content)
        from apps.hosts.crypto import decrypt_secret

        self.assertEqual(
            decrypt_secret(InstallProfile.objects
                           .get(pk=profile_id).admin_password_encrypted),
            HASH)

    def test_a_stored_value_that_predates_the_rule_can_still_be_edited(self):
        """Already-stored values are not re-validated — only a new one is."""
        profile_id = InstallProfile.objects.create(
            name="legacy", image=self.image, disk_target="/dev/sda",
            admin_username="v", ssh_authorized_keys=KEY).id
        InstallProfile.objects.filter(pk=profile_id).update(
            admin_password_encrypted=encrypt_secret("hunter2"))
        self.assertEqual(self._patch(profile_id).status_code, 200)


class PreviewHasNoLiveJobTests(_PreviewFixture):
    """The preview must not arm anything: no job, no tokens, no deadline."""

    def test_a_preview_creates_nothing(self):
        from apps.reprovision.models import RebuildJob

        host = self.create_host("preview-03")
        self._login("preview-admin2", Role.ADMIN)
        self.assertEqual(self._preview(host).status_code, 200)
        self.assertFalse(RebuildJob.objects.exists(),
                         "a preview must not arm a rebuild")

