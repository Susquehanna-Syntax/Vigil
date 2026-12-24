# Code map

Where to start reading when you want to change or trace something. Each entry names
a file and the function to open. `server/vigil/test_code_map.py` fails when one of
them moves, so this page stays right.

## The parts

| Folder | What it is |
|---|---|
| `server/vigil/` | Settings, addresses, signing, licensing, and who may see which site |
| `server/apps/<name>/` | One feature each: its tables, its API and its background jobs |
| `server/templates/`, `server/static/` | The dashboard: plain templates, CSS and JavaScript, no build step |
| `agent/vigil_agent/` | The program on every host |
| `relay/vigil_relay/` | The optional middle point between agents and the server |
| `cli/vigil_cli/` | The `vigil` command |

The Business features are in a separate, private package. The server runs without it.

## A check-in

An agent calls the server; the server never calls an agent.

1. `agent/vigil_agent/__main__.py` `CheckinLoop.run()` goes round: check in, learn, do tasks.
2. `agent/vigil_agent/readings.py` `Readings.gather()` reads the machine. It also decides how often each reading is taken.
3. `agent/vigil_agent/client.py` `checkin()` sends it. `agent/vigil_agent/failover.py` `checkin()` tries the other addresses when one does not answer.
4. `server/apps/hosts/authentication.py` `authenticate_agent()` finds out which host is calling.
5. `server/apps/hosts/views/agent.py` `checkin()` is a list of steps. A `_take_…` step changes the host, a `_store_…` step writes a report, and `_checkin_answer()` builds the reply.
6. Back in the agent, `CheckinLoop.learn()` checks the signatures on the reply.

To report something new: read it in `Readings.gather()`, send it in the agent's `checkin()`, store it in `_store_reports()` on the server.

## A task

1. A person or a rule creates it: `server/apps/tasks/dispatch.py` `resolve_task_spec()` and `task_params()`.
2. It waits for the host's next check-in, where `_hand_over_tasks()` in `server/apps/hosts/views/agent.py` signs it and hands it over.
3. `agent/vigil_agent/__main__.py` `_process_task()` refuses it unless the signature, its age and the host's own allowlist are right. `_execute_script_task()` runs one with several steps.
4. `agent/vigil_agent/runtime.py` `TaskRuntime` runs the steps. Each action is a function in `agent/vigil_agent/actions/`.
5. The result comes to `server/apps/tasks/views/agent.py` `task_result()`. What a result changes besides its own row is in `server/apps/tasks/views/_ingest.py`.

A new action needs a function in `agent/vigil_agent/actions/`, an entry in `server/apps/tasks/registry.py`, and its rules in `server/apps/tasks/spec/`.
Its form in the builder comes from that entry and from the hints in `server/apps/tasks/wiki_actions/params.py`; no page has to change.

**Whatever a page does to a machine, a task can do too.** Backups, passwords, device locks and the like need secrets that must never be in a task. For those, the task only names what to do, and `server/apps/tasks/vigil_steps.py` `carry_out()` starts it on the server, through the same function the page calls. `server/apps/tasks/test_vigil_steps.py` fails when the agent learns something no task can use.

## From an idea to something that runs

1. The builder (`server/static/js/vigil-builder.js`) collects one plan: what, in which order, on which machines, when.
2. `server/apps/builder/plan.py` `read()` checks it and lists every problem. `server/apps/builder/make.py` `make()` turns it into the things below.
3. A **playbook** is tasks in an order: `server/apps/playbooks/models.py` `dispatch_to_host()`.
4. A **baseline** keeps a playbook on its machines: `server/apps/baselines/targeting.py` `dispatch_baseline()` checks, `server/apps/baselines/apply.py` `fix_now()` puts right.
5. An **automation** runs one on a schedule or an event: `server/apps/automations/engine.py`.
6. A **wizard** asks questions and fills in the same plan: `server/apps/wizards/plans.py`.

## An alert

1. The jobs in `server/apps/alerts/tasks.py` look for problems every minute or so. `evaluate_alert_rules()` compares measurements with the rules.
2. `server/apps/alerts/notifications.py` `dispatch_alert_notification()` picks who hears of it.
3. One file in `server/apps/alerts/channels/` sends it: email, Slack, Teams and so on.

## Something on a page

1. `server/templates/pages/` has one template per page, such as `_client_reports.html`.
2. The script with the same name fills it: `server/static/js/vigil-client-reports.js`.
3. The script calls an address in `server/vigil/urls.py`, which leads to a view in one of the apps.

Pages are made of a few shared parts:

* Lists that sort, search and select: `server/static/js/vigil-table.js` `listTable()`.
* Making something step by step: `server/static/js/vigil-steps.js`. Choosing machines: `server/static/js/vigil-target.js` `chooseMachines()`.
* A dialog with a search: `server/static/js/vigil-pickers.js` `openPicker()`.
* Dropdowns, dates and the site page: `server/static/js/shared/`. Jackil has the same files; they come from the design-language repo, so change them there.

[UI-STANDARDS.md](UI-STANDARDS.md) has the rules for how a page looks.

## Jobs that run by themselves

`CELERY_BEAT_SCHEDULE` in `server/vigil/settings.py` lists every one and how often it runs. The name before the dot is the app: `alerts.run_escalations` is in `server/apps/alerts/tasks.py`.

## Who may see and change what

* `server/vigil/scoping/` limits what a person sees to their sites. [site-scoping.md](site-scoping.md) explains it.
* `server/apps/accounts/permissions.py` holds the roles.
* On the host, `agent.yml` has the last word. `agent/vigil_agent/config.py` `load_config()` reads it.

## What the parts say to each other

[wire-protocol.md](wire-protocol.md) describes the messages between agent, relay and server.
`server/vigil/hooks.py` is how the Business features hear what happens: `emit()` announces, `subscribe()` listens.
