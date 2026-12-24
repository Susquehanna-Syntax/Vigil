"""``manage.py upgrade_check``: the 2027.1 upgrade checks, for a terminal or a boot.

Three jobs from one engine (``apps.instance.upgrade``):

* an operator reads the table before they upgrade;
* ``--json`` feeds the wizard's client;
* ``--strict`` is the boot gate in ``entrypoint.sh``, where only a ``blocker``
  stops the container.

The exit codes are the contract the entrypoint parses, so they never change
casually: ``0`` for a readable report, ``2`` when ``--strict`` and a blocker is
present, and ``1`` only when the check run itself blew up — an error in our code
must never be the reason an install fails to boot, so ``entrypoint.sh`` treats
``1`` as "carry on".
"""
from __future__ import annotations

import json

from django.core.management.base import BaseCommand

from apps.instance import upgrade


class Command(BaseCommand):
    help = ("Run the 2027.1 upgrade checks. --strict turns a blocker into exit "
            "code 2; --fix applies one automatic fix.")

    def add_arguments(self, parser):
        parser.add_argument("--json", action="store_true",
                            help="Emit only the JSON report the wizard reads.")
        parser.add_argument("--strict", action="store_true",
                            help="Exit 2 if any check is a blocker (boot gate).")
        parser.add_argument("--fix", metavar="FIX_ID",
                            help="Apply the named automatic fix and exit.")

    def handle(self, *args, **options):
        # SystemExit is control flow, not a check failure: never swallow it.
        try:
            if options["fix"]:
                self._apply_fix(options["fix"], options["json"])
                return
            checks = upgrade.run_checks(before_migrations=options["strict"])
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001 - a broken report is not a broken boot
            self.stderr.write(f"upgrade_check could not run: {type(exc).__name__}: {exc}")
            raise SystemExit(1)

        report = self._report(checks)
        if options["json"]:
            self.stdout.write(json.dumps(report, indent=2))
        else:
            self._table(checks)

        if options["strict"] and report["blockers"]:
            raise SystemExit(2)

    def _report(self, checks: list[upgrade.Check]) -> dict:
        statuses = [c.status for c in checks]
        return {
            "target": upgrade.TARGET_VERSION,
            "checks": [c.to_json() for c in checks],
            "blockers": statuses.count(upgrade.BLOCKER),
            "actions": statuses.count(upgrade.ACTION),
        }

    def _table(self, checks: list[upgrade.Check]) -> None:
        self.stdout.write(f"{upgrade.TARGET_VERSION} upgrade checks "
                          f"({len(checks)} check(s))\n")
        for check in checks:
            self.stdout.write(f"[{check.area:<10}] {check.status:<8} {check.title}")
            self.stdout.write(f"    {check.detail}")
            for item in check.items:
                self.stdout.write(f"      - {self._item(item)}")
            if check.fix_id in upgrade.FIXES:
                self.stdout.write(f"    fix (--fix {check.fix_id})")
            if check.fix_text:
                self._indented("fix:", check.fix_text)
            self.stdout.write("")

    @staticmethod
    def _item(item: dict) -> str:
        return ", ".join(f"{key}={value}" for key, value in item.items())

    def _indented(self, label: str, text: str) -> None:
        lines = text.splitlines() or [""]
        self.stdout.write(f"    {label} {lines[0]}")
        for line in lines[1:]:
            self.stdout.write(f"          {line}")

    def _apply_fix(self, fix_id: str, as_json: bool) -> None:
        try:
            detail = upgrade.apply_fix(fix_id, None)
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001 - an unknown id is our 1, not a traceback
            self.stderr.write(f"upgrade_check --fix {fix_id} failed: "
                              f"{type(exc).__name__}: {exc}")
            raise SystemExit(1)
        if as_json:
            self.stdout.write(json.dumps({"ok": True, "detail": detail}, indent=2))
        else:
            self.stdout.write(detail)
