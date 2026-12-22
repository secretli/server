# After a database restore

Restoring the database to an earlier point in time T (CloudNativePG recovery from the backups, see pscheid92/k8s) leaves the bucket as it is. The ledger in `objects` and the bucket then disagree, in two ways:

- **Objects the ledger holds that the bucket no longer has.** Secrets opened, deleted or expired after T come back as they were at T, but the cleanup removed their objects after T. Such a secret can never be read again; it only looks alive.
- **Objects the bucket holds that the ledger does not know.** Secrets uploaded after T are gone from the database, but their encrypted objects are still in the bucket. Nobody can reach them, and the lifecycle rules in `storage-lifecycle.json` delete them within 10 days, but there is no reason to keep them that long.

Links shared after T no longer work, and transfers under way at T expire on their own. Neither can be repaired.

What has been rehearsed, on 2026-12-22 with PostgreSQL 19 and SeaweedFS on one machine: a dump taken at T and restored into a new database, with a one-time secret opened, a reusable one deleted and another uploaded after T. Step 1 found the first two missing and the third an orphan, and nothing else. The statements that delete, in steps 2 and 3, were only checked for what they select, and none of this has been done after a real restore in production. Read each step before running it, and do the dry runs.

## Before you start

- Stop the server while you reconcile, so that its cleanup does not race you: `kubectl -n secretli scale deployment/secretli --replicas=0`. Leave the web app running; it shows an error while the API is down.
- The bucket `secretli-files` is in the app project. The database backups are not: they are in `patrickscheid-k8s-secretli-db` in the separate backup project, which this credential does not open. A Hetzner credential opens every bucket of its project, so every command below names `secretli-files` explicitly. Run each delete with `--dry-run` first.
- The commands assume the local rclone remote `hetzner:` with the app project's credential and a `psql` session on the restored primary, for example through `kpg connect secretli/secretli-db -- psql`.

## 1. Compare the ledger with the bucket

The keys of the objects the ledger counts as stored and not doomed:

```sql
\copy (SELECT storage_key FROM objects WHERE state = 'stored' AND NOT doomed ORDER BY storage_key) TO 'ledger.txt'
```

The keys in the bucket, in the same form (`blobs/…`):

```sh
rclone lsf --files-only hetzner:secretli-files/blobs/ | sed 's|^|blobs/|' > bucket.txt
```

Then the two differences. `comm` needs both files sorted the same way, whatever the database's and the shell's own orders are:

```sh
export LC_ALL=C
sort -o ledger.txt ledger.txt
sort -o bucket.txt bucket.txt
comm -23 ledger.txt bucket.txt > missing.txt    # in the ledger, not in the bucket
comm -13 ledger.txt bucket.txt > orphans.txt    # in the bucket, not in the ledger
wc -l missing.txt orphans.txt
```

Objects in the `writing` state are uploads under way at T. They are left out on purpose: the server's abandon sweep ends them when their upload session runs out, and aborts their multipart uploads.

## 2. End the secrets whose objects are gone

Ending a secret is what the server does when one is deleted: the row goes, and its object is doomed in the same transaction. The cleanup then deletes the object, which storage answers as done for a key that is already missing, and drops the ledger row.

```sql
BEGIN;
CREATE TEMP TABLE missing (storage_key TEXT PRIMARY KEY) ON COMMIT DROP;
\copy missing FROM 'missing.txt'
SELECT count(*) FROM missing;                                    -- as many as missing.txt has lines
DELETE FROM secrets WHERE storage_key IN (SELECT storage_key FROM missing);
UPDATE objects SET doomed = TRUE WHERE storage_key IN (SELECT storage_key FROM missing);
COMMIT;
```

Check both counts against `missing.txt` before the `COMMIT`; run `ROLLBACK` instead if they differ.

## 3. Delete the objects nobody owns

```sh
rclone delete --files-from orphans.txt hetzner:secretli-files --dry-run
rclone delete --files-from orphans.txt hetzner:secretli-files
```

Multipart uploads started after T that never finished are not objects yet, so `rclone lsf` does not list them. The lifecycle rule aborts them after 2 days.

## 4. Start the server again

```sh
kubectl -n secretli scale deployment/secretli --replicas=2
```

Within a minute the cleanup has removed the doomed objects of step 2. Running step 1 again should then show both files empty, apart from secrets uploaded since the start.

## What a restore cannot undo

A one-time secret opened after T comes back unopened. It stays unreadable only because the cleanup removed its object, which it does within a minute of the end of the download's session, and that is 15 minutes after the download's last request. A secret opened in the last quarter of an hour before the server stopped may therefore still have its object, and step 1 does not tell it apart from one nobody opened: the restore makes it readable once more. To rule that out, leave the server running on the old database for 16 minutes after its last opening, if that database still works, before stopping it. Nothing in the database tells such a secret apart afterwards. The later the restore point, the fewer openings it undoes: restore to the latest point the backups allow.
