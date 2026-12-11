# After a database restore

Restoring the database to an earlier point in time T (CloudNativePG recovery from the backups, see pscheid92/k8s) leaves the bucket as it is. The ledger in `objects` and the bucket then disagree, in two ways:

- **Objects the ledger holds that the bucket no longer has.** Secrets opened, deleted or expired after T come back as they were at T, but the cleanup removed their objects after T. Such a secret can never be read again; it only looks alive.
- **Objects the bucket holds that the ledger does not know.** Secrets uploaded after T are gone from the database, but their encrypted objects are still in the bucket. Nobody can reach them, and the lifecycle rules in `storage-lifecycle.json` delete them within 10 days, but there is no reason to keep them that long.

Links shared after T no longer work, and transfers under way at T expire on their own. Neither can be repaired.

This has not been rehearsed against a real restore. Read each step before running it, and do the dry runs.

## Before you start

- Stop the server while you reconcile, so that its cleanup does not race you: `kubectl -n secretli scale deployment/secretli --replicas=0`. Leave the web app running; it shows an error while the API is down.
- Every Hetzner credential opens every bucket in the project, `secretli-db-backups` included. Every command below names `secretli-files` explicitly. Run each delete with `--dry-run` first.
- The commands assume the local rclone remote `hetzner:` and a `psql` session on the restored primary, for example through `kpg connect secretli/secretli-db -- psql`.

## 1. Compare the ledger with the bucket

The keys of the objects the ledger counts as stored and not doomed:

```sql
\copy (SELECT storage_key FROM objects WHERE state = 'stored' AND NOT doomed ORDER BY storage_key) TO 'ledger.txt'
```

The keys in the bucket, in the same form (`blobs/…`):

```sh
rclone lsf --files-only hetzner:secretli-files/blobs/ | sed 's|^|blobs/|' | sort > bucket.txt
```

Then the two differences:

```sh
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

A one-time secret opened after T comes back unopened. It stays unreadable only because the cleanup removed its object after the opening, which it does within about a minute. A secret opened in the last minute before the server stopped may still have its object, and step 1 does not tell it apart from one nobody opened: the restore makes it readable once more. Nothing in the database tells such a secret apart afterwards. The later the restore point, the fewer openings it undoes: restore to the latest point the backups allow.
