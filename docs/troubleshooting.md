# Troubleshooting

## Connecting

**`SSL is not enabled on the server`**
pghop asks for TLS unless you say otherwise. For a server without it, such as one on your own machine, add `sslmode=disable` to the connection string.

**`this looks like PgBouncer; connect to PostgreSQL directly`**
Some pooler versions refuse the settings the driver sends at the start. Use the address of the server itself.

**`this server is not PostgreSQL but ...`**
The server speaks the same protocol, but has its own releases and fixes, like CockroachDB or Redshift. pghop stops, because its answers would be wrong.

**`PostgreSQL 12 or later is required`**
For anything older, plan the first upgrade by hand from the [release notes](https://www.postgresql.org/docs/release/).

## Warnings in the report

**`this role is not a member of pg_monitor`**
The scan is valid, but some checks saw less. Run `GRANT pg_monitor TO your_role` as an administrator and scan again.

**`this is a standby`**
Scan the primary too. Only it knows the other standbys, the slots and Patroni.

**`skipped database ...`**
Often the role may not connect to that database. Run `GRANT CONNECT ON DATABASE name TO your_role`. Until then nothing in the report covers it.

**`this check failed and its result is missing`**
One check was refused or took too long. A lock held by a migration is a common reason, because pghop waits only 3 seconds. Try again later.

**`rules are more than 30 days old`**
Update pghop, since the rules come with it.

**`the server has files for ...: ALTER EXTENSION was not run`**
A newer package is installed, but the database still uses the old version of the extension. The plan holds the command to finish the update, if one is needed.

## Results

**`could not access file "$libdir/timescaledb-2.17.1"`**
The TimescaleDB package was replaced, and the old library went with it. No session in that database works until the extension is updated too, including pg_cron's. Finish it with `psql -X -d yourdb -c 'ALTER EXTENSION timescaledb UPDATE'`. The `-X` matters: it must be the first command of the session.

**"Check that your package is 1.6.8, which SQL version 1.6 does not show"**
pg_cron and older Citus releases keep the same SQL version across packages, so a bug may or may not apply to you. Look up the package, for example with `dpkg -l | grep postgresql`. With `pghop together --pg 16 pg_cron@1.6.4` you see what applies to it.

**"timescaledb itself is affected"**
One of the extension's own tables stops `pg_upgrade`. Never change it by hand. Update the extension, then run pghop check again.

**"pghop's CI has not upgraded exactly these together"**
The releases should work together according to each project, but no [test](tested-combinations.md) covered your whole set. Rehearse on a copy.

**A CVE is listed, but my distribution fixed it**
Distributions sometimes fix a problem without changing the version number, and pghop only sees the version. Check your vendor's advisory, then [accept the finding](compliance.md#policy-file) with that as the reason.

**An extension says "Confirm it supports PostgreSQL ..."**
It is not one of the [supported extensions](extensions.md), so pghop cannot vouch for it. Check its documentation. You can also [add rules](rules-format.md) and use them with `--rules file:./rules`.

**Why does the plan not go to the newest PostgreSQL?**
Without `--target`, pghop picks the newest major that has had a minor release and that all your known extensions support. Use `--target` to ask for another one and see what is in the way.

**Why does it suggest an older extension release?**
It stays on your current line while that is safe, and offers bigger jumps separately. See [how it decides](how-it-decides.md#which-extension-release).

**It lists a view that has nothing to do with system catalogs**
Views are matched by the names in their text. A view with its own column of the same name can match. Check it and carry on.

**An index is still listed after I rebuilt it**
pghop cannot see whether an index was rebuilt. The step goes away once the server runs a release with the fix.

## The scan is slow

Most scans take a few seconds. More time usually means a very large catalog or a slow network. A cluster gets 5 minutes. Take a snapshot close to the server and analyze it elsewhere:

```shell
pghop snapshot > prod.json
pghop check --snapshot prod.json
```

## Still stuck?

[Open an issue](https://github.com/amgraber/pghop/issues) with the message, `pghop version` and `SELECT version()`. Leave out connection strings, and remember that a snapshot contains the names of your databases and objects.
