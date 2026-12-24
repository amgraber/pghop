# Rules format, version 1

A rules store holds one YAML document per product. `postgres` is required. pghop skips documents whose name starts with an underscore.

Unknown fields are an error, so a typo cannot silently turn a rule off. A change that older versions cannot read gets a new format version and a new feed path (`v1/`, `v2/`), so an installed pghop keeps working.

## Document

| Field | Meaning |
|---|---|
| `product` | `postgres`, or a name for the extension's project |
| `extension` | the name in `pg_extension` |
| `family` | extensions that ship and update together with it |
| `as_of` | the last day someone confirmed the rules are complete |
| `coverage` | what is and is not covered; shown to users |
| `lines` | release lines, newest first |
| `lines_source` | where the versions come from |
| `bundled` | PostgreSQL only: extensions that ship with the server |
| `bugs`, `cves` | lists of advisories |
| `cves_from` | PostgreSQL only: the lowest major whose CVEs are tracked |
| `cves_source` | default source for CVEs without their own |
| `major_changes` | PostgreSQL only: what to handle in a major upgrade |
| `minor_changes` | steps for passing a release of PostgreSQL or the extension |
| `preload` | where the library must stand in `shared_preload_libraries` |
| `update_first` | `true` if nothing else works between replacing the package and updating the extension |
| `catalog` | PostgreSQL only: system columns and functions that went away (`gone`) or changed, per major |
| `released` | version to release date; deadlines count from it |
| `update` | `recreate` if the extension has no update path, `recreate_major` if it has none between majors |
| `bridge` | `true` if the same version must run on both sides of a major upgrade |
| `how` | advice that applies to every update |

## Line

`line` is `"18"` for PostgreSQL and `"0.8"` for extensions. `latest` is its newest release.

- `eol`: end-of-life date, for PostgreSQL
- `pg`: lowest and highest supported PostgreSQL major, required for extensions
- `libs`: lowest version of a system library; `geos` is the only one pghop can read
- `package`: the release to install, when the SQL version in `latest` does not name it
- `breaking`: `true` keeps the line out of the main plan and offers it separately
- `drops`: family members it no longer ships
- `needs`: other extensions it depends on, with the lowest version
- `notes`: one or two sentences for the plan

## Advisory

- `id`, `title`, `source`: required, unless `cves_source` covers the source
- `fixed`: the first fixed version on each release line, required
- `introduced`: the first affected version
- `unconfirmed`: lines where nobody knows; always reported, and marked as such
- `cvss`, or `severity` (`low`, `medium`, `high`, `critical`)
- `component`: `core`, `client` or `contrib`
- `module`: the extension that must be installed for it to matter; pghop hides the CVE when it is not
- `servers`: PostgreSQL releases that trigger the problem. pghop then updates the extension before PostgreSQL reaches them
- `with`: only report it when all these extensions are installed too
- `probe`: only report it when this check finds something
- `action`: what to do after updating

A PostgreSQL major missing from `fixed` counts as not affected. An extension line older than every fixed version counts as affected.

## Major change

`major` is the version it arrives in, or `0` for every major upgrade. `from` limits it to a range of old majors. `extension`, `settings` and `probe` limit it to clusters that use the thing. `level` is `blocker`, `before`, `after` or `review`.

## Minor change

`fixed` lists the releases it belongs to. It applies when an update starts below one and ends at or above it. For extensions, `introduced` leaves out older starting points. `level` is `before` or `after`. `settings` and `probe` limit it.

## Preload

`library` is the name in `shared_preload_libraries`. `first` means nothing may come before it, and `before` lists libraries that must come later. Both need `why` and `source`.

## Probes

Rules never contain SQL. They name a check from the `Probes` list in [`rules.go`](../rules/rules.go). An older pghop that does not know a probe reports the rule anyway and says it could not check.

## Published feed

`rules.json` is `{"format": 1, "published": "...", "files": {"postgres": "...", ...}}`. `rules.json.sig` is the base64 Ed25519 signature of its exact bytes. pghop refuses a feed whose signature does not match its key.
