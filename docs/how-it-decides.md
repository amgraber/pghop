# How pghop decides

Diagrams of what happens between `pghop check` and the report. The parts behind them are in the [system design](design.md).

## One check

```mermaid
flowchart TD
    start([pghop check]) --> rules[Load and validate the rules]
    rules --> src{Where is the data?}
    src -->|live cluster| scan[Scan every database, read-only]
    src -->|--snapshot| file[Read the saved snapshot]
    scan --> snap[(Snapshot)]
    file --> snap
    snap --> find[Match versions and objects against the rules]
    find --> target{--target given?}
    target -->|yes| plan[Build the plan]
    target -->|no| pick[Newest major with a minor release<br/>that all known extensions support]
    pick --> plan
    plan --> policy[Add deadlines and accepted risks]
    policy --> out[Report as text, JSON, Markdown or metrics]
```

The scan and the decision are separate. A scan never needs the rules, and a decision never needs the server. That is why a snapshot taken in a closed network gives the same answer elsewhere.

## All extensions together

For the running major and every later one, pghop picks a release of each extension with the rules further down. The table and the plan use the same choice, so they always agree.

```mermaid
flowchart TD
    a[Next PostgreSQL major] --> b{Does every extension<br/>have a release for it?}
    b -->|no| c[Name the ones that hold it back]
    b -->|yes| d{Must one run the same release<br/>on both sides, and none does?}
    d -->|yes| e{Does a stop at a major<br/>in between solve it?}
    e -->|yes| f[Show it as reachable via that major]
    e -->|no| c
    d -->|no| g[Show the releases]
    g --> h{Upgraded together in CI?}
    f --> h
    h -->|yes| i[Say when]
    h -->|no| j[Say that nobody tried]
```

An extension without rules is listed as not covered, and nothing is promised for the whole set.

## The order of a plan

```mermaid
flowchart TD
    s([Start]) --> a{Would the newest minor release<br/>break an extension?} -->|yes| b[Update that extension first]
    a -->|no| c
    b --> c[Newest minor release of the current major]
    c --> d[Rebuild indexes hit by known bugs<br/>or by a changed sort order]
    d --> e{Staying on this major?}
    e -->|yes| f[Update the other extensions] --> z([Done])
    e -->|no| g[Update extensions to a release<br/>that runs on both majors]
    g --> h[Prepare: settings, slots,<br/>subscriptions, Patroni, Citus, Spock]
    h --> i[pg_upgrade, or your provider's upgrade]
    i --> j[After: statistics, slots, backups,<br/>extensions with no shared release]
    j --> z
```

Problems that stop `pg_upgrade` come before all of this, under RESOLVE FIRST.

The minor release comes first for three reasons. It closes known vulnerabilities at once, it needs no `pg_upgrade`, and it fixes bugs that a major upgrade would carry along in corrupted indexes.

## Which extension release

pghop first drops the releases that cannot work: those that do not support the target, are older than yours, or no longer ship a part you use. The rest is ranked. An earlier line always beats all later ones together:

1. It also supports the current major, so it can be installed before the upgrade.
2. It works on the newest minor release of PostgreSQL.
3. The system libraries on the server are new enough.
4. It has no open CVEs.
5. It is on the release line you already use.
6. It keeps the same major version of the extension.
7. It has no known breaking changes.

So a newer line is only chosen when it gains something. Otherwise the plan offers it as an optional step for later.

```mermaid
flowchart TD
    x[Extension] --> k{Rules for it?}
    k -->|no| u[Shown as unknown,<br/>you confirm it]
    k -->|yes| s{A release for<br/>both majors?}
    s -->|yes| b[Update before the upgrade]
    s -->|no| m{Must both sides run<br/>the same version?}
    m -->|no| af[Change the version<br/>during the upgrade]
    m -->|yes| mid{Does a major in<br/>between help?}
    mid -->|yes| two[Two upgrades]
    mid -->|no| stop[Blocker: use dump or<br/>logical replication]
```

TimescaleDB is an example of the last branch. No release runs on both PostgreSQL 14 and 18, so the plan goes from 14 to 17, updates TimescaleDB, and then goes to 18.

## Is this version affected?

```mermaid
flowchart TD
    a[Installed version] --> i{Older than the version<br/>that introduced it?}
    i -->|yes| no([Not affected])
    i -->|no| u{Marked as unconfirmed<br/>for this release line?}
    u -->|yes| un([Shown as unconfirmed])
    u -->|no| f{Is there a fix on<br/>this line?}
    f -->|yes| o{Older than the fix?}
    o -->|yes| yes([Affected])
    o -->|no| no
    f -->|no| p{An extension that is<br/>older than every fix?}
    p -->|yes| yes
    p -->|no| no
```

PostgreSQL's records name every affected major, so a major without a fix is not affected. Extensions rarely do that, so an old line without a fix counts as affected.

A CVE in a bundled module, such as `pgcrypto`, only shows up when that extension is installed. A bug tied to certain indexes or columns only shows up when you have some.

## Exit code

```mermaid
flowchart TD
    s([Check finished]) --> a{Every cluster reached?}
    a -->|no| two([Exit 2])
    a -->|yes| b{Using --fail-on<br/>or --fail-overdue?}
    b -->|no| zero([Exit 0])
    b -->|yes| c{Everything could be read?}
    c -->|no| two
    c -->|yes| d{An open finding over<br/>the limit?}
    d -->|yes| one([Exit 1])
    d -->|no| zero
```

An incomplete scan never passes a gate. Accepted risks do not count until their date has passed.
