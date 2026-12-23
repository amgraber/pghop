# Using pghop for audits

pghop gives you evidence. It does not make you compliant, and no tool can promise that. It covers PostgreSQL and its extensions, not the operating system, the network or access control.

```sh
pghop check --fleet fleet.yaml --policy policy.yaml --format markdown > report.md
```

The report holds, for each cluster, the date of the scan, every installed component, open findings with the day their fix came out, the deadline, how late you are, the accepted risks, and what the scan could not see. It names the date and SHA-256 of the rules, so you can show later what it was checked against.

## Policy file

```yaml
days: {critical: 30, high: 30, medium: 90, low: 180}   # from the release of the fix
accept:
  - id: CVE-2026-116325
    cluster: billing            # leave out for every cluster
    reason: reindexdb is not used here
    owner: Dana
    until: 2027-03-31           # required; afterwards the finding is open again
```

These days are the defaults. Findings without a severity count as high. Use `--fail-overdue` to stop a pipeline when a deadline has passed.

## What it can support

| Requirement | Part of the report |
|---|---|
| PCI DSS 4.0.1, 6.3.1 to 6.3.3: rank vulnerabilities, keep an inventory, install critical patches within a month | findings, inventory, deadlines |
| DORA RTS 2024/1774, Article 10: automated scanning, tracking of open-source components, patch deadlines | all of it; run it on a schedule |
| NIS2 Implementing Regulation 2024/2690, Annex 6.6 and 6.10: timely patches, documented reasons for skipped ones | deadlines, accepted risks |
| ISO/IEC 27001:2022, A.5.9 and A.8.8: inventory, technical vulnerabilities | inventory, findings |

This mapping is our reading, not legal advice. Check it with your auditor.

## What an auditor may ask

- **Backports.** Distributions and cloud providers fix CVEs without changing the version, so some findings may already be fixed for you. Record those as accepted, with the vendor's advisory as the reason.
- **Coverage.** The report prints what the rules cover for each product.
- **The scanner itself.** It needs no superuser, only reads, and sends nothing anywhere.
