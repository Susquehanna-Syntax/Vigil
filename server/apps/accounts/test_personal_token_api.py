"""Personal token *management* (GitHub #109, phase 109.2).

Phase 109.1 made a ``vpt_`` token authenticate read-only; this file is the minting
surface the account page drives: create (the raw value leaves the server once),
list, revoke and regenerate, under the 10-token cap and the account throttle.

Two things every test here watches: the raw value leaves the server exactly once
and is never stored, listed or logged afterwards; and a token cannot reach these
endpoints at all — a read grant must not be able to mint or retire credentials.
"""

import logging
import re
import uuid
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.api_tokens import DENYLIST_URL_NAMES, url_name_denied
from apps.accounts.models import MAX_PERSONAL_TOKENS, PersonalToken, Role, UserProfile
from apps.accounts.urls import urlpatterns as accounts_urlpatterns

LIST_URL = "/api/v1/accounts/tokens/"

#: What a list row says about a token — and nothing else. No hash, no raw value.
ROW_KEYS = {"id", "name", "prefix", "created_at", "last_used_at", "expires_at",
            "revoked_at"}


#: These tests exercise the token cap, so the mint throttle is lifted out of
#: their way. The throttle has its own tests; the cap must still answer 409,
#: not merely be hidden behind a 429.
_UNLIMITED_MINTS = override_settings(REST_FRAMEWORK={
    **settings.REST_FRAMEWORK,
    "DEFAULT_THROTTLE_RATES": {
        **settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_RATES", {}),
        "personal_token_create": "1000/min",
    },
})


def make_user(username: str, role=Role.VIEWER):
    user = get_user_model().objects.create_user(username=username, password="pw-for-tests-1")
    UserProfile.objects.create(user=user, role=role)
    return user


def as_session(user) -> APIClient:
    client = APIClient()
    client.force_login(user)
    return client


def as_token(raw: str) -> APIClient:
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {raw}")
    return client


class _MintTests(TestCase):
    """Base for everything here that drives the endpoints.

    The throttle keys on the user id, and a test database hands that primary
    key out again for every test, so one mint per test is nine mints in the
    cache from the previous ones. Clearing is what makes "the third create is
    429" mean the third create in *this* test.
    """

    def setUp(self):
        super().setUp()
        cache.clear()


@_UNLIMITED_MINTS
class CreateTests(_MintTests):
    def setUp(self):
        super().setUp()
        self.user = make_user("mint-ops")
        self.client = as_session(self.user)

    def post(self, payload):
        return self.client.post(LIST_URL, payload, content_type="application/json")

    def test_create_returns_the_raw_value_once(self):
        response = self.post({"name": "grafana panel"})
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        raw = body["token"]
        self.assertTrue(raw.startswith("vpt_"), raw)
        self.assertEqual(body["name"], "grafana panel")
        self.assertEqual(body["prefix"], raw[len("vpt_"):len("vpt_") + 8])
        self.assertIsNone(body["revoked_at"])
        self.assertIsNone(body["last_used_at"])
        self.assertEqual(set(body) - {"token"}, ROW_KEYS)

        row = PersonalToken.objects.get(pk=body["id"])
        self.assertTrue(row.key_hash.startswith("sha256$"))
        self.assertNotIn(raw, row.key_hash)

        # ...and it never comes back on a read.
        listed = self.client.get(LIST_URL)
        self.assertEqual(listed.status_code, 200)
        self.assertNotIn(raw, listed.content.decode())
        self.assertNotIn("token", listed.json()[0])

    def test_the_raw_value_works_as_a_credential(self):
        """What the page hands the user is the credential 109.1 enforces."""
        raw = self.post({"name": "home assistant"}).json()["token"]
        self.assertEqual(as_token(raw).get("/api/v1/hosts/").status_code, 200)

    def test_the_response_shape_is_the_documented_one(self):
        """The account page reads these keys; the schema documents them."""
        from vigil.schema_check import assert_shape

        from .api_schema import (
            AccountsPersonalTokenCreatedSerializer,
            AccountsPersonalTokenRowSerializer,
        )

        assert_shape(self, self.post({"name": "grafana"}).json(),
                     AccountsPersonalTokenCreatedSerializer)
        assert_shape(self, self.client.get(LIST_URL).json()[0],
                     AccountsPersonalTokenRowSerializer)

    def test_expiry_is_applied_when_chosen(self):
        for days in (30, 90, 365, "90"):
            response = self.post({"name": f"expires {days}", "expires_in_days": days})
            self.assertEqual(response.status_code, 201, response.content)
            expiry = PersonalToken.objects.get(pk=response.json()["id"]).expires_at
            self.assertIsNotNone(expiry)
            drift = abs((expiry - timezone.now()) - timedelta(days=int(days)))
            self.assertLess(drift, timedelta(minutes=5), str(expiry))

    def test_no_expiry_is_the_default(self):
        for payload in ({"name": "no expiry"}, {"name": "null expiry", "expires_in_days": None}):
            response = self.post(payload)
            self.assertEqual(response.status_code, 201, response.content)
            self.assertIsNone(response.json()["expires_at"])

    def test_only_the_offered_expiry_choices_are_accepted(self):
        """Seven days is not a choice the page offers and not one the server
        invents: an unrecognised value is a 400, never a silent no-expiry."""
        for bad in (7, 0, -30, "31", 30.5, True, False, "soon", [30], {"days": 30}):
            response = self.post({"name": "odd", "expires_in_days": bad})
            self.assertEqual(response.status_code, 400, f"{bad!r}: {response.content}")
        self.assertEqual(PersonalToken.objects.count(), 0)

    def test_a_digit_string_has_to_be_digits_this_parser_reads(self):
        """``"¹⁰".isdigit()`` is true and ``int("¹⁰")`` raises. Superscript,
        Circled and Arabic-Indic digits all arrive from a paste, a keyboard
        layout or a JSON encoder that did not normalise, and every value the
        endpoint does not offer answers 400 — including the ones ``int()``
        cannot reach."""
        for bad in ("¹⁰", "⑨₀", "٣٠", "۹۰", "٣٦٥", "⁵",
                    "3" * 5000, "٩٠"):
            response = self.post({"name": "pasted", "expires_in_days": bad})
            self.assertEqual(response.status_code, 400, f"{bad[:12]!r}: {response.content}")
        self.assertEqual(PersonalToken.objects.count(), 0)

    def test_a_body_that_is_not_an_object_is_a_400(self):
        """JSON scalars and arrays parse cleanly and have no ``.get``; the body
        is read as a request body here, so they are answered like any other
        unreadable one."""
        for body in ('"grafana"', "42", "30.5", "[1, 2]", "null", "true", '"90"'):
            response = self.client.post(LIST_URL, body, content_type="application/json")
            self.assertEqual(response.status_code, 400, f"{body}: {response.content}")
        self.assertEqual(PersonalToken.objects.count(), 0)

    def test_name_is_required_and_bounded(self):
        for bad in ({}, {"name": None}, {"name": ""}, {"name": "   "},
                    {"name": "t" * 81}, {"name": 42}, {"name": {"a": 1}}, {"name": ["grafana"]}):
            response = self.post(bad)
            self.assertEqual(response.status_code, 400, f"{bad!r}: {response.content}")
        self.assertEqual(PersonalToken.objects.count(), 0)

        self.assertEqual(self.client.post(
            LIST_URL, "{ not json", content_type="application/json").status_code, 400)

    def test_the_name_is_stripped_and_kept_to_the_model(self):
        response = self.post({"name": "  grafana panel  "})
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()["name"], "grafana panel")
        self.assertEqual(PersonalToken.objects.get().name, "grafana panel")

    def test_a_name_of_only_text_the_column_holds(self):
        """A label is one line of printable text. Control bytes are what a paste
        drags in — a NUL, a stray escape — and a column that cannot keep one
        answers with a database error instead of a 400."""
        for bad in ("a\x00b", "a\x1fb", "grafana\npanel", "grafana\tpanel",
                    "grafana\x1b[31m", "grafana\x7f"):
            response = self.post({"name": bad})
            self.assertEqual(response.status_code, 400, f"{bad!r}: {response.content}")
        self.assertEqual(PersonalToken.objects.count(), 0)

        # Ordinary punctuation, spacing and non-ASCII text stay fine.
        for good in ("grafana · prod", "n8n: 'dash'", "dash-2", "панель"):
            response = self.post({"name": good})
            self.assertEqual(response.status_code, 201, f"{good!r}: {response.content}")
            PersonalToken.objects.all().delete()

    def test_anonymous_is_refused(self):
        client = APIClient()
        self.assertIn(client.get(LIST_URL).status_code, (401, 403))
        self.assertIn(client.post(LIST_URL, {"name": "x"},
                                  content_type="application/json").status_code, (401, 403))


@_UNLIMITED_MINTS
class CapTests(_MintTests):
    def setUp(self):
        super().setUp()
        self.user = make_user("cap-ops")
        self.client = as_session(self.user)

    def fill(self, count):
        for i in range(count):
            response = self.client.post(LIST_URL, {"name": f"token {i}"},
                                        content_type="application/json")
            self.assertEqual(response.status_code, 201, response.content)

    def test_the_eleventh_active_token_is_refused(self):
        self.assertEqual(MAX_PERSONAL_TOKENS, 10)
        self.fill(MAX_PERSONAL_TOKENS)
        response = self.client.post(LIST_URL, {"name": "one too many"},
                                    content_type="application/json")
        self.assertEqual(response.status_code, 409, response.content)
        self.assertIn("error", response.json())
        self.assertEqual(PersonalToken.objects.filter(user=self.user).count(),
                         MAX_PERSONAL_TOKENS)

    def test_a_refused_rotation_leaves_the_token_it_was_replacing(self):
        """Regenerate retires before it mints, so an account that is already
        over the cap has to be refused without losing anything: a 409 that left
        the old token revoked would be the one answer that costs the owner a
        working credential."""
        self.fill(MAX_PERSONAL_TOKENS)
        over_cap, _raw = PersonalToken.mint(name="eleven", user=self.user)
        response = self.client.post(f"{LIST_URL}{over_cap.pk}/regenerate/")
        self.assertEqual(response.status_code, 409, response.content)
        self.assertIsNone(PersonalToken.objects.get(pk=over_cap.pk).revoked_at)
        self.assertTrue(PersonalToken.objects.get(pk=over_cap.pk).is_active)
        self.assertEqual(PersonalToken.objects.filter(user=self.user).count(),
                         MAX_PERSONAL_TOKENS + 1)

    def test_a_revoked_token_frees_its_slot(self):
        """The cap is on live grants, so retiring one has to make room."""
        self.fill(MAX_PERSONAL_TOKENS)
        first = PersonalToken.objects.filter(user=self.user).first()
        self.assertEqual(self.client.delete(f"{LIST_URL}{first.pk}/").status_code, 204)
        response = self.client.post(LIST_URL, {"name": "replacement"},
                                    content_type="application/json")
        self.assertEqual(response.status_code, 201, response.content)

    def test_an_expired_token_frees_its_slot(self):
        self.fill(MAX_PERSONAL_TOKENS - 1)
        PersonalToken.mint(name="stale", user=self.user,
                           expires_at=timezone.now() - timedelta(seconds=1))
        response = self.client.post(LIST_URL, {"name": "fresh"},
                                    content_type="application/json")
        self.assertEqual(response.status_code, 201, response.content)

    def test_the_cap_is_per_user(self):
        self.fill(MAX_PERSONAL_TOKENS)
        response = as_session(make_user("cap-other")).post(
            LIST_URL, {"name": "mine"}, content_type="application/json")
        self.assertEqual(response.status_code, 201, response.content)


class ListTests(_MintTests):
    def setUp(self):
        super().setUp()
        self.user = make_user("list-ops")
        self.other = make_user("list-other")
        self.client = as_session(self.user)

    def create(self, name="n8n", **kwargs):
        return self.client.post(LIST_URL, {"name": name, **kwargs},
                                content_type="application/json").json()

    def test_rows_describe_the_token_and_nothing_secret(self):
        created = self.create(expires_in_days=30)
        PersonalToken.mint(name="theirs", user=self.other)

        body = self.client.get(LIST_URL).json()
        self.assertEqual(len(body), 1, body)
        row = body[0]
        self.assertEqual(set(row), ROW_KEYS)
        self.assertEqual(row["id"], created["id"])
        self.assertEqual(row["name"], "n8n")
        self.assertEqual(row["prefix"], created["prefix"])
        self.assertIsNotNone(row["created_at"])
        self.assertIsNotNone(row["expires_at"])
        self.assertNotIn(created["token"], str(row))
        self.assertNotIn(PersonalToken.objects.get(pk=created["id"]).key_hash, str(row))

    def test_revoked_tokens_stay_listed_with_their_revocation(self):
        """``revoked_at`` is only a useful field if a retired token still shows,
        so the page can say which of your tokens are gone."""
        created = self.create("retired")
        self.client.delete(f"{LIST_URL}{created['id']}/")
        rows = {row["name"]: row for row in self.client.get(LIST_URL).json()}
        self.assertIn("retired", rows)
        self.assertIsNotNone(rows["retired"]["revoked_at"])

    def test_nothing_of_another_users_token_shows(self):
        created = self.create("mine")
        PersonalToken.mint(name="theirs", user=self.other)
        body = as_session(self.other).get(LIST_URL).json()
        self.assertEqual([row["name"] for row in body], ["theirs"])
        self.assertNotIn(created["token"], str(body))

    def test_list_is_newest_first(self):
        first = self.create("first")
        second = self.create("second")
        self.assertEqual([row["id"] for row in self.client.get(LIST_URL).json()],
                         [second["id"], first["id"]])

    def test_last_used_at_shows_after_a_request(self):
        created = self.create("grafana")
        self.assertIsNone(self.client.get(LIST_URL).json()[0]["last_used_at"])
        as_token(created["token"]).get("/api/v1/hosts/")
        self.assertIsNotNone(self.client.get(LIST_URL).json()[0]["last_used_at"])


class RevokeTests(_MintTests):
    def setUp(self):
        super().setUp()
        self.owner = make_user("rev-owner")
        self.stranger = make_user("rev-stranger")
        self.client = as_session(self.owner)

    def create(self, name="dash", **kwargs):
        return self.client.post(LIST_URL, {"name": name, **kwargs},
                                content_type="application/json").json()

    def test_owner_revokes_and_the_token_stops_working(self):
        created = self.create()
        response = self.client.delete(f"{LIST_URL}{created['id']}/")
        self.assertEqual(response.status_code, 204, response.content)
        row = PersonalToken.objects.get(pk=created["id"])
        self.assertIsNotNone(row.revoked_at)
        self.assertFalse(row.is_active)
        self.assertEqual(as_token(created["token"]).get("/api/v1/hosts/").status_code, 401)

    def test_revoking_a_row_leaves_the_row_for_the_history(self):
        created = self.create()
        self.client.delete(f"{LIST_URL}{created['id']}/")
        self.assertEqual(self.client.delete(f"{LIST_URL}{created['id']}/").status_code, 204)
        self.assertEqual(PersonalToken.objects.filter(user=self.owner).count(), 1)

    def test_only_the_owner_can_revoke(self):
        created = self.create()
        url = f"{LIST_URL}{created['id']}/"
        self.assertEqual(as_session(self.stranger).delete(url).status_code, 404)
        self.assertIsNone(PersonalToken.objects.get(pk=created["id"]).revoked_at)

    def test_unknown_id_is_404(self):
        self.assertEqual(self.client.delete(f"{LIST_URL}{uuid.uuid4()}/").status_code, 404)
        self.assertEqual(
            self.client.post(f"{LIST_URL}{uuid.uuid4()}/regenerate/").status_code, 404)

    def test_a_malformed_id_is_not_a_500(self):
        self.assertIn(self.client.delete(f"{LIST_URL}not-a-uuid/").status_code, (400, 404))


@_UNLIMITED_MINTS
class RegenerateTests(_MintTests):
    def setUp(self):
        super().setUp()
        self.owner = make_user("regen-owner")
        self.stranger = make_user("regen-stranger")
        self.client = as_session(self.owner)

    def create(self, name="grafana", **kwargs):
        return self.client.post(LIST_URL, {"name": name, **kwargs},
                                content_type="application/json").json()

    def test_regenerate_revokes_the_old_and_the_new_one_works(self):
        created = self.create()
        response = self.client.post(f"{LIST_URL}{created['id']}/regenerate/")
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()

        old = PersonalToken.objects.get(pk=created["id"])
        self.assertIsNotNone(old.revoked_at)
        self.assertFalse(old.is_active)
        self.assertEqual(as_token(created["token"]).get("/api/v1/hosts/").status_code, 401)

        fresh = PersonalToken.objects.get(pk=body["id"])
        self.assertNotEqual(fresh.pk, old.pk)
        self.assertTrue(fresh.is_active)
        self.assertEqual(body["token"][:4], "vpt_")
        self.assertEqual(as_token(body["token"]).get("/api/v1/hosts/").status_code, 200)

    def test_regenerate_keeps_the_name_and_the_expiry(self):
        created = self.create("n8n read", expires_in_days=90)
        body = self.client.post(f"{LIST_URL}{created['id']}/regenerate/").json()
        self.assertEqual(body["name"], "n8n read")
        self.assertEqual(body["expires_at"], created["expires_at"])
        self.assertEqual(set(body) - {"token"}, ROW_KEYS)

    def test_rotating_at_the_cap_still_works(self):
        """Regenerate retires and mints in one step, so an account already at
        the cap can still rotate a token: the invariant is "never more than
        ten active", not "never mint while holding ten"."""
        for _ in range(MAX_PERSONAL_TOKENS):
            self.create()
        oldest = PersonalToken.objects.filter(user=self.owner).first()
        response = self.client.post(f"{LIST_URL}{oldest.pk}/regenerate/")
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(
            PersonalToken.objects.filter(user=self.owner, revoked_at__isnull=True).count(),
            MAX_PERSONAL_TOKENS)

    def test_a_retired_token_is_not_brought_back(self):
        created = self.create("done with")
        self.client.delete(f"{LIST_URL}{created['id']}/")
        response = self.client.post(f"{LIST_URL}{created['id']}/regenerate/")
        self.assertEqual(response.status_code, 409, response.content)
        self.assertEqual(PersonalToken.objects.filter(user=self.owner).count(), 1)

    def test_an_expired_token_is_not_brought_back(self):
        """Regenerating keeps the expiry setting, and re-issuing an expired
        expiry would mint a token that is dead on arrival."""
        expired, _raw = PersonalToken.mint(
            name="lapsed", user=self.owner, expires_at=timezone.now() - timedelta(seconds=1))
        response = self.client.post(f"{LIST_URL}{expired.pk}/regenerate/")
        self.assertEqual(response.status_code, 409, response.content)
        self.assertEqual(PersonalToken.objects.filter(user=self.owner).count(), 1)
        self.assertFalse(PersonalToken.objects.get(pk=expired.pk).is_active)

    def test_only_the_owner_can_regenerate(self):
        created = self.create()
        response = as_session(self.stranger).post(f"{LIST_URL}{created['id']}/regenerate/")
        self.assertEqual(response.status_code, 404, response.content)
        self.assertIsNone(PersonalToken.objects.get(pk=created["id"]).revoked_at)


class TokenCannotManageTokensTests(_MintTests):
    """Spec item 5: this surface is session-only. 109.1 reserved the names;
    here they exist, and the reservation has to bite."""

    def setUp(self):
        super().setUp()
        self.user = make_user("self-minter", role=Role.ADMIN)
        _row, self.raw = PersonalToken.mint(name="grafana", user=self.user)
        self.mine = PersonalToken.objects.get(user=self.user)

    def test_every_accounts_route_is_denylisted(self):
        """From the URL table, so a new accounts route lands here before it can
        land in a breach."""
        for pattern in accounts_urlpatterns:
            self.assertIn(pattern.name, DENYLIST_URL_NAMES,
                          f"accounts endpoint {pattern.name!r} is not denylisted")
        for name in ("personal-token-list", "personal-token-detail",
                     "personal-token-regenerate"):
            self.assertTrue(url_name_denied(name), name)

    def test_every_token_route_refuses_a_token(self):
        client = as_token(self.raw)
        for method, path in (
            ("get", LIST_URL),
            ("post", LIST_URL),
            ("delete", f"{LIST_URL}{self.mine.pk}/"),
            ("post", f"{LIST_URL}{self.mine.pk}/regenerate/"),
        ):
            response = getattr(client, method)(path, {"name": "by token"},
                                               content_type="application/json")
            self.assertEqual(response.status_code, 403, f"{method.upper()} {path}")
        self.assertEqual(PersonalToken.objects.filter(user=self.user).count(), 1)
        self.assertIsNone(PersonalToken.objects.get(pk=self.mine.pk).revoked_at)

    def test_the_owners_session_still_works_afterwards(self):
        client = as_session(self.user)
        self.assertEqual(client.get(LIST_URL).status_code, 200)
        self.assertEqual(client.post(LIST_URL, {"name": "by session"},
                                     content_type="application/json").status_code, 201)


@override_settings(
    REST_FRAMEWORK={
        **settings.REST_FRAMEWORK,
        "DEFAULT_THROTTLE_RATES": {
            **settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_RATES", {}),
            "personal_token_create": "2/min",
        },
    }
)
class CreateThrottleTests(_MintTests):
    def test_minting_is_rate_limited_per_user(self):
        """A loop over create is how an account fills up with tokens nobody can
        name; the accounts throttle pattern answers 429 before that."""
        client = as_session(make_user("throttle-ops"))
        for i in range(2):
            self.assertEqual(client.post(LIST_URL, {"name": f"t{i}"},
                                         content_type="application/json").status_code, 201)
        self.assertEqual(client.post(LIST_URL, {"name": "third"},
                                     content_type="application/json").status_code, 429)
        # Reading the list is not minting, and another user is untouched.
        self.assertEqual(client.get(LIST_URL).status_code, 200)
        other = as_session(make_user("throttle-other"))
        self.assertEqual(other.post(LIST_URL, {"name": "mine"},
                                    content_type="application/json").status_code, 201)


class _CapturingHandler(logging.Handler):
    """Every line the project logs while a request runs, formatted."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.lines = []

    def emit(self, record):
        try:
            self.lines.append(self.format(record))
        except Exception:
            self.lines.append(str(record.msg))


class _CaptureLogs:
    def __enter__(self):
        self.handler = _CapturingHandler()
        self.root = logging.getLogger()
        self.previous = self.root.level
        self.root.addHandler(self.handler)
        self.root.setLevel(logging.DEBUG)
        return self.handler

    def __exit__(self, *exc):
        self.root.removeHandler(self.handler)
        self.root.setLevel(self.previous)
        return False


class ShippedDefaultsTests(SimpleTestCase):
    def test_the_mint_scope_ships_with_a_rate(self):
        """The throttle reads the scope out of settings at request time, so a
        scope wired to a view and left out of the default dict is a KeyError on
        every create in a real deployment — which no test here would see."""
        self.assertIn("personal_token_create",
                      settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"])


class NothingRawIsLoggedTests(_MintTests):
    def setUp(self):
        super().setUp()
        self.user = make_user("quiet-ops")
        self.client = as_session(self.user)

    def test_create_list_regenerate_and_revoke_log_no_secret(self):
        with _CaptureLogs() as captured:
            created = self.client.post(LIST_URL, {"name": "grafana"},
                                       content_type="application/json").json()
            self.client.get(LIST_URL)
            body = self.client.post(f"{LIST_URL}{created['id']}/regenerate/").json()
            self.client.delete(f"{LIST_URL}{body['id']}/")
        text = "\n".join(captured.lines)
        for raw in (created["token"], body["token"]):
            self.assertNotIn(raw, text)
        self.assertNotIn(PersonalToken.objects.get(pk=created["id"]).key_hash, text)


class AuditTests(_MintTests):
    """Account changes are audited through ``apps_business.audits``, and the
    entry names a token by its display prefix — an audit log holding a raw
    token is a credential store with worse access control than the API."""

    def setUp(self):
        super().setUp()
        self.user = make_user("audited-ops")
        self.client = as_session(self.user)

    def test_audit_records_the_prefix_only(self):
        from unittest import mock

        # patch() on the module attribute: the view imports `record` at call
        # time, and a swallowed write must not turn this into a false pass.
        with mock.patch("apps_business.audits.models.record") as record:
            created = self.client.post(LIST_URL, {"name": "grafana"},
                                       content_type="application/json").json()
            body = self.client.post(f"{LIST_URL}{created['id']}/regenerate/").json()
            self.client.delete(f"{LIST_URL}{body['id']}/")

        self.assertEqual(record.call_count, 3, record.call_args_list)
        actions = [call.args[0] for call in record.call_args_list]
        for wanted in ("account.personal_token_created",
                       "account.personal_token_regenerated",
                       "account.personal_token_revoked"):
            self.assertIn(wanted, actions)
        targets = " ".join(str(call.kwargs.get("target")) for call in record.call_args_list)
        self.assertNotIn(created["token"], targets)
        self.assertNotIn(body["token"], targets)
        self.assertIn(created["prefix"], targets)


class AccountPageMarkupTests(SimpleTestCase):
    """The account page is this feature's whole UI and no browser runs in these
    gates, so the markup and the wiring are the artifact (same reasoning as
    ``test_api_pane_wiring``)."""

    @classmethod
    def setUpClass(cls):
        from pathlib import Path

        repo = Path(__file__).resolve().parents[3]
        cls.template = (repo / "server/templates/pages/_settings.html").read_text()
        cls.js = (repo / "server/static/js/vigil-settings.js").read_text()

    #: The pane container itself, not the nav button that shares its name.
    PANE_OPEN = '<div class="settings-pane active" data-pane="account">'
    NEXT_PANE = '<div class="settings-pane" data-pane='

    def account_pane(self) -> str:
        start = self.template.index(self.PANE_OPEN)
        return self.template[start:self.template.index(self.NEXT_PANE, start)]

    def token_section(self) -> str:
        """The card phase 109.2 adds, not the whole account pane: older cards in
        the pane have their own baseline exceptions."""
        pane = self.account_pane()
        start = pane.index('id="personal-tokens-card"')
        end = pane.index('{% translate "Sign-in sessions" %}', start)
        return pane[start:end]

    def test_the_section_is_on_the_account_page(self):
        pane = self.account_pane()
        self.assertIn("{% translate \"API token\" %}", pane)
        self.assertIn('id="personal-tokens-card"', pane)
        self.assertIn('id="personal-tokens-list"', pane)
        self.assertIn('id="personal-token-name"', pane)
        self.assertIn('id="personal-token-expiry"', pane)
        for days in ("30", "90", "365"):
            self.assertIn(f'value="{days}"', pane)

    def test_the_read_only_note_is_there(self):
        self.assertIn("read-only", self.account_pane())

    def test_the_actions_the_page_declares_are_defined(self):
        """A ``data-act`` with no function of that name behind it is a button
        that does nothing. ``test_inline_handlers`` covers the templates; the
        row markup this feature generates at runtime is covered here."""
        declared = set(re.findall(r'data-act="(\w+)"', self.account_pane()))
        declared |= set(re.findall(r'data-act="(\w+)"', self.js))
        for action in ("createPersonalToken", "regeneratePersonalToken",
                       "revokePersonalToken"):
            self.assertIn(action, declared, f"{action} has no button")
            self.assertRegex(self.js, rf"\n(?:async )?function {action}\(",
                             f"{action} is never defined")

    def test_the_page_asks_for_its_data(self):
        self.assertRegex(self.js, r"data\.pane === 'account'[\s\S]{0,200}loadPersonalTokens\(\)")
        self.assertIn("function loadPersonalTokens(", self.js)

    def test_no_inline_handlers_and_no_inline_styles(self):
        section = self.token_section()
        for bad in ("onclick=", "onchange=", "style=\""):
            self.assertNotIn(bad, section)
        self.assertNotIn('onclick="', self.js)

    def test_the_row_builder_escapes_every_token_value_it_interpolates(self):
        """A token name is user text, and the row is built as markup: an
        unescaped ``${token.…}`` is an injection into the account page."""
        start = self.js.index("function _personalTokenRow(")
        builder = self.js[start:self.js.index("\n}\n", start)]
        self.assertIn("escHtml", builder)
        for expression in re.findall(r"\$\{([^}]*)\}", builder):
            if "token." in expression:
                self.assertTrue(re.match(r"\s*(escHtml|escAttr)\(", expression),
                                f"unescaped interpolation: {expression}")
