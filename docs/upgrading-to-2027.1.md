# Upgrading to Vigil 2027.1

For an install running 2026.16 or 2026.17. Most people need three steps: back up, start the new version, upgrade the agents.

Upgrade to 2027.1 before any later version: 2027.2 removes the old migration files.
If you sign in through Civil, upgrade Civil first.

## 1. Before you start

Make a backup. A database that has been upgraded does not go back to an older version; you would restore this instead.

```bash
./scripts/vigil-backup.sh
```

Then look at your `.env`:

- **`VIGIL_RUN_AS_ROOT`** does nothing any more. Delete the line.
- **`VIGIL_PUBLIC_URL` starts with `https://`, and you also sign in at `http://<address>:9200`?** That sign-in no longer
  sticks, because the sign-in cookie is now only sent over HTTPS. To keep it, set `VIGIL_SECURE_COOKIES=false`.
- **`VIGIL_TIMEZONE` is not UTC?** Schedules used to run in UTC and now run in that time zone. After the upgrade, the
  upgrade page has a button that keeps them at the moment they run today.
- **The machine has little memory?** Every service now has a limit. The table in the [changelog](../CHANGELOG.md) names the
  variables that change them.

## 2. Upgrade the server

With Compose, take the new `docker-compose.yml` as well as the new image, because it has a new service in it:

```bash
git pull
docker compose pull
docker compose up -d
docker compose ps
```

The first start runs `volume-init`, which hands your volumes to the user Vigil now runs as. With many OS images this can
take a while. It happens once.

Every Vigil container must show the new version, `celery-worker` and `celery-beat` too. One that was left behind keeps
running the old code against the new database.

Without Compose, change the owner of the volumes yourself first. The changelog has the command.

**If a container stops at once,** its log lists what is in the way and how to clear it. Nothing has been changed in the
database at that point:

```bash
docker compose logs --tail=80 web
```

## 3. Look at the upgrade page

Open **Settings → Upgrade to 2027.1**. It checks this install and says what, if anything, is left to do.

## 4. Upgrade the agents

The server does not upgrade agents by itself. On the upgrade page, open **Agents**, pick the machines and start a wave: it
upgrades a few at a time and pauses when too many fail.

- Agents from 2026.16.0 on keep working until you do. Older ones raise an alert.
- After its upgrade an agent makes its own key at its first check-ins, and signs everything it sends. The machine then leaves
  the list **Agents without a registered key**. Give it a few minutes and reload the page.
- When every agent has a key, set `VIGIL_AGENT_LEGACY_BEARER=unkeyed` in `.env` and run `docker compose up -d`. A copied
  token is then worth nothing for a machine that signs.
- Upgrade your relays too.
- An agent in a container needs its data folder on a volume. Otherwise it loses its key when the container is made again.

**Machines in managed mode** only do what their `agent.yml` allows. New features need new entries in its allowlist, for
example `baseline_check` for baselines and `ssh_keys_apply` for SSH keys. Folder and volume backups have their own
switches: see [backups](backups.md). Upgrade the agent first, then add the entry.

## What looks different afterwards

- A playbook with auto-enroll on is now a **baseline**, for the same machines. Nothing starts to run because of it.
- A machine that reports a different machine ID waits for approval again. Expect this after you reinstall one and keep its
  `agent.yml`.
- Atlassian shuts Opsgenie down on 5 April 2027. Move alerts that go there to another channel before then.

Everything that is new is in the [changelog](../CHANGELOG.md).
