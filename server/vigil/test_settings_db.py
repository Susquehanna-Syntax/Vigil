"""Persistent database connections (GitHub #73).

Django closed and re-opened a Postgres connection on every request because the
database block set no ``CONN_MAX_AGE``. These tests pin the fix from the three
angles it can regress: the settings the deployment actually gets, the startup
warning for an over-long lifetime, and Celery's Django fixup, which keeps a
forked worker from inheriting its parent's socket.

The settings assertions reload ``vigil.settings`` under a patched environment
(the same ``patch.dict`` discipline as ``apps/accounts/test_cache_settings.py``)
because ``DATABASES`` is computed once, at import, so patching the environment
around an already-imported module proves nothing on its own.
"""

import importlib
import os
import tempfile
import threading
import time
from unittest.mock import patch

from django.db import OperationalError, connections
from django.db.backends.sqlite3.base import DatabaseWrapper
from django.test import SimpleTestCase, override_settings

from vigil import settings as vigil_settings
from vigil.startup_checks import collect_problems, collect_warnings

_GOOD_ENV = {
    "VIGIL_SIGNING_KEY_SEED": "sL/+T7Bu4Kq/6eJgvFyEIb+vnqxmDGHK5UHj0yekqC8=",
    "VIGIL_PUBLIC_URL": "https://vigil.example.com",
}


def _reload_database(**env):
    """``DATABASES["default"]`` after reloading settings with ``env`` applied.

    A ``None`` value removes the key (so an unset override really is unset,
    rather than the empty string ``int()`` would choke on). The reload under the
    patched environment is undone in the ``finally``, still reading through a
    copy of the returned dict, so a failure here never leaves the rest of the
    suite pointed at Postgres.
    """
    update = {k: v for k, v in env.items() if v is not None}
    remove = [k for k, v in env.items() if v is None]
    try:
        with patch.dict("os.environ", update, clear=False):
            for key in remove:
                os.environ.pop(key, None)
            importlib.reload(vigil_settings)
            return dict(vigil_settings.DATABASES["default"])
    finally:
        importlib.reload(vigil_settings)


class PostgresConnectionSettingsTests(SimpleTestCase):
    def test_postgres_reuses_a_connection_for_sixty_seconds(self):
        db = _reload_database(USE_SQLITE=None, POSTGRES_HOST="db",
                              VIGIL_DB_CONN_MAX_AGE=None)
        self.assertEqual(db["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual(db["CONN_MAX_AGE"], 60)
        self.assertIs(db["CONN_HEALTH_CHECKS"], True)

    def test_the_env_var_overrides_the_lifetime(self):
        db = _reload_database(USE_SQLITE=None, POSTGRES_HOST="db",
                              VIGIL_DB_CONN_MAX_AGE="0")
        self.assertEqual(db["CONN_MAX_AGE"], 0)

    def test_health_checks_stay_on_with_the_override(self):
        # The point of CONN_HEALTH_CHECKS: a connection that died across a
        # Postgres restart is replaced, not surfaced as a 500. No switch.
        db = _reload_database(USE_SQLITE=None, POSTGRES_HOST="db",
                              VIGIL_DB_CONN_MAX_AGE="300")
        self.assertIs(db["CONN_HEALTH_CHECKS"], True)

    def test_the_web_server_closes_its_connection_after_each_request(self):
        # Its requests each get a new thread, so a kept connection is a lost one.
        with patch.dict(connections.settings["default"], {"CONN_MAX_AGE": 60}):
            importlib.reload(importlib.import_module("vigil.asgi"))
            self.assertEqual(connections.settings["default"]["CONN_MAX_AGE"], 0)

    def test_sqlite_opens_a_connection_per_request_as_before(self):
        db = _reload_database(USE_SQLITE="1")
        self.assertEqual(db["ENGINE"], "django.db.backends.sqlite3")
        self.assertNotIn("CONN_MAX_AGE", db)
        self.assertNotIn("CONN_HEALTH_CHECKS", db)


class SqliteTransactionTests(SimpleTestCase):
    def test_a_transaction_that_reads_first_waits_its_turn_to_write(self):
        """Two requests at once: the second waits instead of failing with
        "database is locked"."""
        options = _reload_database(USE_SQLITE="1").get("OPTIONS", {})
        with tempfile.TemporaryDirectory() as folder:
            def connect():
                return DatabaseWrapper({**connections["default"].settings_dict,
                                        "NAME": f"{folder}/t.sqlite3", "OPTIONS": options}, "race")

            first, second = connect(), connect()
            with first.cursor() as cursor:
                cursor.execute("CREATE TABLE t (n integer)")
            read, errors = threading.Event(), []

            def slow():
                try:
                    with first.cursor() as cursor:
                        cursor.execute("BEGIN " + (first.transaction_mode or ""))
                        cursor.execute("SELECT * FROM t")
                        read.set()
                        time.sleep(0.3)
                        cursor.execute("INSERT INTO t VALUES (1)")
                        cursor.execute("COMMIT")
                except OperationalError as exc:
                    errors.append(exc)

            first.inc_thread_sharing()
            worker = threading.Thread(target=slow)
            worker.start()
            self.assertTrue(read.wait(5))
            with second.cursor() as cursor:
                cursor.execute("INSERT INTO t VALUES (2)")
                worker.join()
                cursor.execute("SELECT count(*) FROM t")
                count = cursor.fetchone()[0]
            first.dec_thread_sharing()
            first.close()
            second.close()
        self.assertEqual((errors, count), ([], 2))


class ConnectionLifetimeWarningTests(SimpleTestCase):
    @override_settings(DEBUG=False)
    def test_a_lifetime_above_the_gate_warns_once(self):
        with patch.dict("os.environ", {"VIGIL_DB_CONN_MAX_AGE": "900"}):
            warnings = collect_warnings()
        self.assertEqual(len(warnings), 1)
        self.assertIn("VIGIL_DB_CONN_MAX_AGE", warnings[0])

    @override_settings(DEBUG=False)
    def test_the_boundary_is_exclusive(self):
        # 600 is the gate; only strictly above it warns.
        for value in ("600", "601"):
            expect = 1 if value == "601" else 0
            with self.subTest(value=value), \
                    patch.dict("os.environ", {"VIGIL_DB_CONN_MAX_AGE": value}):
                self.assertEqual(len(collect_warnings()), expect)

    @override_settings(DEBUG=False)
    def test_the_default_and_zero_produce_nothing(self):
        for value in ("60", "0"):
            with self.subTest(value=value), \
                    patch.dict("os.environ", {"VIGIL_DB_CONN_MAX_AGE": value}):
                self.assertEqual(collect_warnings(), [])

    @override_settings(DEBUG=False)
    def test_unset_produces_nothing(self):
        env = {k: v for k, v in os.environ.items() if k != "VIGIL_DB_CONN_MAX_AGE"}
        with patch.dict("os.environ", env, clear=True):
            self.assertEqual(collect_warnings(), [])

    @override_settings(DEBUG=False, SECRET_KEY="a-real-random-key")
    def test_a_long_lifetime_is_a_warning_never_a_refusal(self):
        # Spec: do not refuse. The lifetime check must not leak into the list
        # that stops the instance starting.
        env = {**_GOOD_ENV, "VIGIL_DB_CONN_MAX_AGE": "900"}
        with patch.dict("os.environ", env, clear=True):
            self.assertEqual(collect_problems(), [])


class CeleryForkConnectionTests(SimpleTestCase):
    def test_celery_closes_a_forked_workers_inherited_connection(self):
        # With persistent connections a prefork child must not reuse its
        # parent's socket. Celery's Django fixup already drops it on
        # worker_process_init, closing the file descriptor without sending a
        # terminate over the shared socket (a plain close() in the child would
        # end the parent's session). Vigil relies on that and adds no handler
        # of its own, so the fixup has to stay switched on.
        from vigil.celery import app

        self.assertIn("celery.fixups.django:fixup", app.fixups)
        from celery.fixups.django import DjangoWorkerFixup

        self.assertTrue(callable(DjangoWorkerFixup.on_worker_process_init))
