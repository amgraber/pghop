# System design

## What it is for

Upgrading PostgreSQL means answering several questions together: which release, which extension versions, in which order, and what in this particular database will break. The answers are spread over release notes, CVE records, changelogs and bug reports. pghop brings them to one cluster and turns them into an ordered plan.

**Goals**

- Give a correct order, not only a list of problems.
- Be safe to run on production: read only, short locks, few connections.
- Say what it does not know. Silence must never look like "fine".
- Work without internet access and without anything installed on the server.

**Not goals**

- Running the upgrade. pghop prints commands and never executes them.
- Replacing a rehearsal on a copy.
- Watching a server all the time. It is a command you run or schedule.

## Overview

```mermaid
flowchart TD
    up[Release notes, CVE records, changelogs] --> cur[Daily rules job and human review]
    cur -->|built into each release| cli
    cur --> feed[Signed rules feed]
    feed -.->|only if you ask for it| cli
    subgraph yours [Your network]
        who[A person, CI or cron] --> cli[pghop]
        cli -->|read-only SQL| pg[(PostgreSQL clusters)]
        cli --> out[Text, JSON, Markdown, metrics]
    end
```

pghop is one Go binary with no services and no state. By default the only connection it opens is the one to your database. The feed is optional and not published yet, so today the rules come with the binary.

## Parts

```mermaid
flowchart TD
    main[cmd/pghop<br/>options and exit codes] --> fleet[internal/fleet<br/>many clusters, policy]
    fleet --> inspect[internal/inspect<br/>reads the server]
    fleet --> advise[internal/advise<br/>findings and plan]
    main --> store[rules<br/>stores, format, signature]
    main --> report[internal/report<br/>output]
    inspect --> snap[(Snapshot)]
    snap --> advise
    store --> advise
    advise --> rep[(Report)]
    rep --> report
```

| Part | Does | Does not |
|---|---|---|
| `inspect` | runs SQL and returns a snapshot | know any rule |
| `advise` | compares a snapshot with rules | touch a network, a file or the clock |
| `rules` | loads, checks and verifies rules | run anything they contain |
| `fleet` | runs many checks, applies the policy | stop because one cluster failed |
| `report` | formats a finished report | decide anything |

`advise` depends only on its inputs, so every reported incident can be kept as a small unit test.

## A scan

```mermaid
sequenceDiagram
    participant P as pghop
    participant S as PostgreSQL
    P->>S: connect, BEGIN READ ONLY with fixed search_path and timeouts
    P->>S: version, provider, standby?, privileges
    P->>S: databases and settings
    P->>S: cluster checks (slots, roles, prepared transactions, ...)
    par up to 4 databases at once
        P->>S: connect, BEGIN READ ONLY
        P->>S: extensions, sort orders, indexes (one round trip)
        P->>S: object checks (one round trip)
        P->>S: views and functions that use system catalogs
        S-->>P: rows
    end
    P->>P: Snapshot
```

- **Few round trips.** Checks are combined, so network delay matters little. 32 databases, one with 5,000 tables, take 1.3 s locally and 2.1 s with 25 ms of delay. A database with 100,000 tables takes 8 s.
- **Failures stay small.** If a combined query fails, its parts run one by one. A check that the server refuses is named in the report, and the others still count.
- **Bounded.** 30 seconds per statement, 3 seconds for a lock, 5 minutes per cluster.
- **Nothing left behind.** All settings belong to the transaction, so a connection pooler does not pass them on.

## Data

**Snapshot.** Versions, extensions, setting names and the names of affected objects, as JSON. It has a format number, and pghop refuses one made by a newer version. It holds no table data. Names can still be sensitive, so treat the file with care.

**Rules.** One YAML file per product. They list releases, support ranges, CVEs, known bugs and upgrade steps, each with a source. See the [rules format](rules-format.md).

**Report.** Findings, a plan, the inventory, and notes on what could not be checked. The JSON output is this structure.

## How rules reach you

```mermaid
flowchart TD
    s[Upstream sources] --> j[Daily job drafts changes]
    j --> r[A person reviews and merges]
    r --> b[Built into the next release]
    r --> k[Signed with Ed25519]
    k --> f[Feed]
    f --> v{Does the signature<br/>match?}
    v -->|yes| ok[pghop uses the rules]
    v -->|no| no[pghop refuses them]
```

Only release dates enter without review, because they are plain facts from release notes. The date of a rules file moves only when nothing is waiting for review. pghop prints that date and warns after 30 days.

Rules can also come from a folder, a PostgreSQL table or your own HTTPS server. New kinds of stores implement the `Store` interface with three methods.

## Trust

| Threat | Protection |
|---|---|
| Rules that try to run SQL | Rules hold no SQL. They name checks that are compiled in |
| A forged or changed feed | Ed25519 signature over the exact bytes, HTTPS only, except on localhost |
| A database owner plants a function to run with the scanner's rights | `search_path` is fixed to `pg_catalog` |
| A scan changes something | Read-only transactions |
| An index name with control characters forges report lines | Control and direction characters are removed from output |
| A password in the output | Fleet and policy errors do not quote the file. Fleet files read passwords from the environment |
| A malformed rules file or snapshot crashes it | Strict parsing and fuzz tests |

## Choices and their price

| Choice | Why | Price |
|---|---|---|
| A command, not an extension | works on managed services and before anything is installed | it does not watch continuously |
| Rules as data, checks as code | rules can update without trusting them to run code | a new kind of check needs a new release |
| Built-in rules by default | works offline, nothing leaves your network | they age with the binary |
| Unknown is reported as unknown | a gap must not look like a pass | more lines to read |
| Stay on the current extension line if it is safe | fewer changes at once | not always the newest release |
| Two upgrades when no extension release bridges the gap | it works, where a direct jump does not | twice the work |

## Known limits

- It sees one node. In a Citus or Spock setup, run it on each. A standby does not know the others.
- It compares upstream versions. Fixes that a vendor backports without changing the version are not visible.
- It does not know which versions a cloud provider offers.
- It reads the SQL version of an extension, not the library on disk.
- Views and functions are matched by the names in their text, so a view that only looks alike can be listed.

## How it is tested

- **Unit tests** replay reported incidents as snapshots.
- **PostgreSQL 13 to 19** each get a real scan on every change.
- **Real upgrades** follow the printed plan with `pg_upgrade`, on x86 and ARM.
- **Real clusters** of Patroni, Citus and Spock are upgraded the same way.
- **Fuzzing** covers rules and snapshots.
- **The tutorial** runs as written.

[Failures people reported](real-failures.md) lists each case, including what was never tested.
