# Backups of stack volumes

Vigil can back up the Docker volumes of the stacks it manages to S3 storage, and restore
them. Any S3 API works: AWS, Cloudflare R2, Backblaze B2, MinIO, Wasabi.

## Setting it up

1. **Allow it on the host**, in its `agent.yml`, and restart the agent:

   ```yaml
   allow_volume_backup: true
   allow_volume_restore: true    # separate, because it replaces data
   ```

2. **Set the storage** in Settings, under Backups. A policy can also have storage of its own.
3. **Add a policy** in the stack's editor, on the Backups tab.

The host needs to reach the storage itself. It also needs the helper image
(`VIGIL_VOLUME_BACKUP_HELPER_IMAGE`, a pinned Alpine by default), which Docker pulls the first
time. A host without access to a registry needs that image loaded beforehand.

## Getting a backup that is worth something

Copying the files of a running database can give you a copy that does not start. Either:

- **stop the stack** while its files are read (it starts again as soon as they are), or
- **run a command before**, in one of the stack's services, that writes a dump into the
  volume. It is a command with its arguments and not a shell line. For example `pg_dump`,
  `-U`, `app`, `-f`, `/var/lib/postgresql/data/dump.sql`, one per line. If it fails, no
  backup is made.

Try a restore to a new volume now and then. It does not touch the stack.

## What is stored, and who can read it

Each backup is a gzipped tar, encrypted on the host with AES-256-GCM under a key of its own.
A file that was changed, cut short or put together from others does not open. The key is kept in
Vigil's database, encrypted. The storage login never leaves the server: hosts get addresses
that are good for one part and one hour.

**The keys are only in Vigil.** If you lose Vigil's database and its own backups, the volume
backups cannot be opened. So back up Vigil as well, and note that:

- deleting a policy deletes its backups. If the storage is gone for good, you can let the policy
  go without them;
- a stack or host that still has backups cannot be deleted before its policies are.

## Restoring

Every restore takes a 2FA code and is in the audit log.

- **To a new volume**, named `<stack>_<volume>-restore-<date>-<id>`. The stack goes on as it is.
- **In place**, which also takes the stack's name. The backup is unpacked into a temporary volume
  and checked to the last byte first. Only then is the stack stopped, the content
  replaced, and the stack started. The old content stays in the volume until the new one is
  complete, so there must be room for both, besides the temporary volume. If the copy fails, or the
  host goes down halfway, the old content comes back.

**Download** gives you the decrypted `.tar.gz`, through the Vigil server. The address is good for two
minutes and for you alone.

## When it goes wrong

A failed backup raises an alert on the host, which ends with the next run that works. So does a
scheduled backup that could not start. A backup that a host never started fails after 24 hours, one that
went silent after 6. An upload that broke off is removed from the storage; as a safety net, give the bucket a
lifecycle rule that aborts incomplete multipart uploads.

One backup can be 312 GB, compressed.
