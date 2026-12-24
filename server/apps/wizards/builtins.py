"""The wizards every install ships with.

They are written to the database after each ``migrate``, so an upgrade brings
new and changed ones along. A wizard is recognised by its slug; one a person
made under the same slug is theirs and is left alone.
"""
import logging

from .models import Wizard

logger = logging.getLogger("apps.wizards")


def _field(field_id, kind, label, **config):
    return {"id": field_id, "type": kind, "label": label, **config}


def _choice(field_id, label, choices, **config):
    """*choices* maps each value to the words shown for it."""
    return _field(field_id, "choice", label, options=list(choices), labels=choices, **config)


def _name(default):
    return _field("name", "text", "Name", max_length=120, default=default)


_SITE = _field("site", "site", "Site", required=False)

#: A package or winget id; the same letters the task editor accepts for an app.
_PACKAGE = {"max_length": 200, "regex": r"^[A-Za-z0-9][A-Za-z0-9._+:@/~-]*$"}

BUILTINS = (
    {
        "slug": "patch-window",
        "name": "Patch window",
        "description": "Install updates on a group of machines, at a set time, with the "
                       "reboots you choose.",
        "target": "update_policy",
        "steps": [
            {"id": "machines", "title": "Machines", "fields": [
                _name("Patch window"),
                _SITE,
                _field("tag", "tag", "Only machines with this tag", required=False,
                       help="With None, every managed machine is patched."),
            ]},
            {"id": "window", "title": "Window", "fields": [
                _choice("hour", "Starts at", {str(h): f"{h:02d}:00" for h in range(24)},
                        default="2", help="In the Vigil server's time zone."),
                _choice("weekdays", "On", {
                    "*": "Every day", "1-5": "Monday to Friday", "0,6": "Saturday and Sunday",
                    "1": "Monday", "2": "Tuesday", "3": "Wednesday", "4": "Thursday",
                    "5": "Friday", "6": "Saturday", "0": "Sunday"}, default="*"),
                _field("hours", "number", "Length in hours", min=1, max=24, default=4),
            ]},
            {"id": "updates", "title": "Updates", "fields": [
                _choice("linux", "Linux updates", {"security": "Security updates only",
                                                   "all": "Every update"}, default="security"),
                _field("delay", "number", "Wait this many days after a Windows update comes out",
                       min=0, max=365, default=7),
                _choice("reboot", "When an update needs a reboot", {
                    "in_window": "Reboot inside the window",
                    "ask": "Ask the person at the machine",
                    "never": "Leave it to me"}, default="in_window"),
                _choice("approval", "Before updates are installed", {
                    "automatic": "Go ahead on its own", "approve": "Wait for my approval"},
                    default="automatic"),
            ]},
        ],
        "template": """\
name: '{{ answers.name }}'
site_id: '{{ answers.site }}'
target_tags:
  - '{{ answers.tag }}'
enabled: true
patch_enabled: true
cron_minute: '0'
cron_hour: '{{ answers.hour }}'
cron_dow: '{{ answers.weekdays }}'
window_hours: '{{ answers.hours }}'
linux_updates: '{{ answers.linux }}'
deferral_days: '{{ answers.delay }}'
reboot: '{{ answers.reboot }}'
approval_mode: '{{ answers.approval }}'
""",
    },
    {
        "slug": "full-disk-cleanup",
        "name": "Clean up a full disk",
        "description": "Clear out what can go on a machine, as soon as its disk alert goes off.",
        "target": "plan",
        "steps": [
            {"id": "alert", "title": "Alert", "fields": [
                _choice("severity", "Act on", {"critical": "Critical disk alerts only",
                                               "warning": "Warnings too"}, default="critical",
                        help="With the alert rules Vigil ships, a warning means over 80% full "
                             "and critical over 90%."),
            ]},
            {"id": "cleanup", "title": "Cleanup", "fields": [
                _field("temp", "bool", "Delete old files in /tmp", default=True),
                _field("days", "number", "Older than this many days", min=1, max=365, default=7,
                       show_if={"field": "temp", "equals": True}),
                _field("logs", "bool", "Empty the logs of Docker containers", default=False),
                _field("images", "bool", "Delete Docker images nothing uses", default=False),
                _field("cache", "bool", "Delete the Docker build cache", default=False),
                _field("own", "task", "A task of your own", required=False),
            ]},
            {"id": "name", "title": "Name", "fields": [_name("Clean up a full disk"), _SITE]},
        ],
        "template": """\
name: '{{ answers.name }}'
site_id: '{{ answers.site }}'
steps:
  - $if: {field: temp, equals: true}
    kind: action
    action: clear_temp_files
    params: {older_than_days: '{{ answers.days }}'}
    run: always
  - $if: {field: logs, equals: true}
    kind: action
    action: clear_docker_logs
    params: {}
    run: always
  - $if: {field: images, equals: true}
    kind: action
    action: image_prune
    params: {all: true}
    run: always
  - $if: {field: cache, equals: true}
    kind: action
    action: build_cache_prune
    params: {}
    run: always
  - $if: {field: own, not_empty: true}
    kind: task
    definition_id: '{{ answers.own }}'
    run: always
when: event
event:
  trigger: event
  event: alert_sent
  min_severity: '{{ answers.severity }}'
  match_text: disk
  same_host: true
""",
    },
    {
        "slug": "install-an-app",
        "name": "Install an app",
        "description": "A task that installs one app on Windows, on Linux, or on both. You pick "
                       "the machines when you deploy it.",
        "target": "task",
        "steps": [
            {"id": "app", "title": "App", "fields": [
                _field("app_name", "text", "App name", max_length=80, help="For example VLC"),
                _field("systems", "choice", "Install it on",
                       options=["Windows and Linux", "Windows", "Linux"],
                       default="Windows and Linux"),
            ]},
            {"id": "packages", "title": "Packages", "fields": [
                _field("winget_id", "text", "Winget id for Windows", **_PACKAGE,
                       help="For example VideoLAN.VLC",
                       show_if={"field": "systems", "in": ["Windows and Linux", "Windows"]}),
                _field("package", "text", "Package name for Linux", **_PACKAGE,
                       help="For example vlc",
                       show_if={"field": "systems", "in": ["Windows and Linux", "Linux"]}),
            ]},
        ],
        "template": """\
name: 'Install {{ answers.app_name }}'
description: 'Installs {{ answers.app_name }}.'
risk: standard
actions:
  - $if: {field: systems, in: [Windows and Linux, Windows]}
    id: install-windows
    type: app_install
    when: agent.os == "windows"
    params:
      app: '{{ answers.winget_id }}'
      source: winget
  - $if: {field: systems, in: [Windows and Linux, Linux]}
    id: install-linux
    type: install_package
    when: agent.os == "linux"
    params:
      package_name: '{{ answers.package }}'
""",
    },
    {
        "slug": "scheduled-reboot",
        "name": "Scheduled reboot",
        "description": "Restart the machines you choose, on a schedule.",
        "target": "plan",
        "steps": [
            {"id": "machines", "title": "Machines", "fields": [
                _field("machines", "machines", "Which machines should restart?"),
            ]},
            {"id": "when", "title": "When", "fields": [
                _field("when", "schedule", "Schedule",
                       default={"minute": "0", "hour": "3", "day": "*", "month": "*",
                                "weekday": "0"}),
            ]},
            {"id": "people", "title": "People", "fields": [
                _field("notify", "bool", "Tell whoever is signed in first", default=True),
                _field("message", "text", "What to tell them", max_length=200,
                       default="This computer restarts soon. Please save your work.",
                       show_if={"field": "notify", "equals": True}),
                _field("wait", "number", "Seconds between the message and the restart",
                       min=0, max=3600, default=300, show_if={"field": "notify", "equals": True}),
            ]},
            {"id": "name", "title": "Name", "fields": [_name("Scheduled reboot"), _SITE]},
        ],
        "template": """\
name: '{{ answers.name }}'
site_id: '{{ answers.site }}'
machines: '{{ answers.machines }}'
steps:
  - $if: {field: notify, equals: true}
    kind: action
    action: reboot
    params:
      notify: true
      notify_message: '{{ answers.message }}'
      delay_seconds: '{{ answers.wait }}'
    run: worked
  - $if: {field: notify, equals: false}
    kind: action
    action: reboot
    params: {}
    run: worked
when: event
event:
  trigger: schedule
schedule:
  minute: '{{ answers.when.minute }}'
  hour: '{{ answers.when.hour }}'
  dom: '{{ answers.when.day }}'
  month: '{{ answers.when.month }}'
  dow: '{{ answers.when.weekday }}'
""",
    },
    {
        "slug": "new-starter-workstation",
        "name": "New starter workstation",
        "description": "A task that gets a Linux workstation ready for a new person: their "
                       "account and their apps.",
        "target": "task",
        "steps": [
            {"id": "person", "title": "Person", "fields": [
                _field("username", "text", "Username", max_length=32,
                       regex="^[a-z_][a-z0-9_-]*$",
                       help="Lowercase letters, digits, hyphens and underscores."),
                _field("admin", "bool", "Let them use sudo", default=False),
            ]},
            {"id": "apps", "title": "Apps", "fields": [
                _field("apps", "multi_choice", "Install", required=False,
                       options=["firefox-esr", "thunderbird", "libreoffice", "vlc", "keepassxc",
                                "git", "curl", "flameshot"],
                       default=["libreoffice", "keepassxc"],
                       help="Package names as Debian and Ubuntu know them."),
                _field("extra", "text", "One more package", required=False, **_PACKAGE),
            ]},
        ],
        "template": """\
name: 'Workstation for {{ answers.username }}'
description: 'Creates the account {{ answers.username }} and installs their apps.'
risk: high
actions:
  - id: account
    type: create_user
    params:
      username: '{{ answers.username }}'
      shell: /bin/bash
  - $if: {field: admin, equals: true}
    id: sudo
    type: add_user_to_group
    params:
      username: '{{ answers.username }}'
      group: sudo
  - $each: answers.apps
    $as: app
    id: 'install-{{ app }}'
    type: install_package
    params:
      package_name: '{{ app }}'
  - $if: {field: extra, not_empty: true}
    id: install-extra
    type: install_package
    params:
      package_name: '{{ answers.extra }}'
""",
    },
)


def sync_builtins() -> None:
    """Create the shipped wizards and bring older copies up to date. One that
    already reads the same is not written, so its version does not move."""
    for shipped in BUILTINS:
        wizard = Wizard.objects.filter(slug=shipped["slug"]).first()
        if wizard is None:
            wizard = Wizard(slug=shipped["slug"], builtin=True)
        elif not wizard.builtin:
            logger.info("the built-in wizard %s is skipped: that slug is taken", shipped["slug"])
            continue
        elif all(getattr(wizard, key) == value for key, value in shipped.items()):
            continue
        for key, value in shipped.items():
            setattr(wizard, key, value)
        wizard.save()


def sync_after_migrate(sender, using="default", plan=(), **kwargs) -> None:
    from django.db import connections

    # Migrating backwards past this app's tables leaves nothing to write to.
    if using == "default" and Wizard._meta.db_table in connections[using].introspection.table_names():
        sync_builtins()
