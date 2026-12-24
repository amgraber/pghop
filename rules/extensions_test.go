package rules

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

var updatePage = flag.Bool("update", false, "rewrite docs/extensions.md")

func pgRange(l Line) string {
	if l.PG[0] == l.PG[1] {
		return fmt.Sprint(l.PG[0])
	}
	return fmt.Sprintf("%d to %d", l.PG[0], l.PG[1])
}

// docs/extensions.md is written from the rules, so it cannot promise something else.
func TestExtensionsPage(t *testing.T) {
	files, err := builtin{}.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	set, err := Build(files)
	if err != nil {
		t.Fatal(err)
	}
	var docs []*Doc
	for name, f := range files {
		d, err := Parse(f)
		if err != nil {
			t.Fatal(name, err)
		}
		if d.Extension != "" {
			docs = append(docs, d)
		}
	}
	sort.Slice(docs, func(i, j int) bool { return strings.ToLower(docs[i].Product) < strings.ToLower(docs[j].Product) })

	b := &bytes.Buffer{}
	b.WriteString("# Supported extensions\n\n<!-- Written by: go test ./rules -run Page -update -->\n\n")
	fmt.Fprintf(b, "pghop knows the releases, supported PostgreSQL versions and upgrade steps of these %d extensions.\n\n", len(docs))
	b.WriteString("| Extension | Name in PostgreSQL | Newest release | PostgreSQL versions | CVEs known | Bugs known |\n|---|---|---|---|---|---|\n")
	for _, d := range docs {
		// The newest line may not cover every major, so show the whole range.
		lo, hi := d.Lines[0].PG[0], d.Lines[0].PG[1]
		for _, l := range d.Lines {
			lo, hi = min(lo, l.PG[0]), max(hi, l.PG[1])
		}
		fmt.Fprintf(b, "| [%s](#%s) | `%s` | %s | %d to %d | %d | %d |\n", d.Product, strings.ToLower(d.Product), d.Extension, d.Lines[0].Install(), lo, hi, len(d.CVEs), len(d.Bugs))
	}
	b.WriteString("\nThe PostgreSQL versions are for all listed releases together; the details show each one. 0 CVEs means none are recorded in the rules, not that the extension is free of them. What was searched is listed below.\n")
	b.WriteString("\n## Extensions that ship with PostgreSQL\n\nThese are covered by the PostgreSQL rules, including their CVEs:\n\n")
	bundled := append([]string{}, set.Postgres.Bundled...)
	sort.Strings(bundled)
	b.WriteString("`" + strings.Join(bundled, "`, `") + "`\n")
	b.WriteString("\n## Any other extension\n\npghop still lists it and plans everything else. It marks the extension as unknown and asks you to confirm that it supports the new PostgreSQL version. It never reports it as fine.\n\nYou can [write rules for it](rules-format.md), or [ask for it](https://github.com/amgraber/pghop/issues).\n\n## Details\n")
	for _, d := range docs {
		fmt.Fprintf(b, "\n### %s\n\n", d.Product)
		if len(d.Family) > 0 {
			fmt.Fprintf(b, "Includes `%s`.\n\n", strings.Join(d.Family, "`, `"))
		}
		b.WriteString("| Release | PostgreSQL |\n|---|---|\n")
		for _, l := range d.Lines {
			fmt.Fprintf(b, "| %s | %s |\n", l.Install(), pgRange(l))
		}
		fmt.Fprintf(b, "\nCoverage: %s Rules from %s. [Source](%s)\n", d.Coverage, d.AsOf, d.LinesSource)
	}
	samePage(t, "extensions", b.Bytes())
}

// samePage compares a page in docs/ with what it should say, or rewrites it with -update.
func samePage(t *testing.T, name string, want []byte) {
	t.Helper()
	page := "../docs/" + name + ".md"
	if *updatePage {
		if err := os.WriteFile(page, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, _ := os.ReadFile(page)
	if !bytes.Equal(bytes.ReplaceAll(have, []byte("\r\n"), []byte("\n")), want) {
		t.Errorf("%s is out of date; run: go test ./rules -run Page -update", page)
	}
}

// docs/tested-combinations.md is written from the recorded CI runs.
func TestCombinationsPage(t *testing.T) {
	all, err := AllTested()
	if err != nil {
		t.Fatal(err)
	}
	b := &bytes.Buffer{}
	b.WriteString(`# Tested combinations

<!-- Written by: go test ./rules -run Page -update -->

These upgrades were run for real, with every listed extension in the same database. Each run:

1. installs the oldest packages that PostgreSQL's apt archive still has for Ubuntu 24.04, and fills two databases: up to 2.5 million rows a table, with views, materialized views and indexes that depend on the extensions
2. asks pghop for a plan, then replaces the packages with the newest ones
3. follows the plan, including the major upgrade
4. checks that queries give the same answers as before and that each extension still works: indexes are used, cron jobs run, partition maintenance runs, statements are audited

The [workflow](../.github/workflows/combinations.yml) repeats them every week with whatever is newest then, so it also notices when a new release breaks a combination.

`)
	short := func(v string) string { return strings.TrimSuffix(v, ".0") }
	for _, x := range all {
		if len(x.Extensions) < 2 || x.From >= x.To || x.Date == "" || !strings.HasPrefix(x.Run, "https://github.com/") {
			t.Errorf("incomplete result: %+v", x)
		}
		compression := ""
		if x.Compression {
			compression = "\n\nWith TimescaleDB's own packages: compressed chunks, a continuous aggregate, and scheduled jobs."
		}
		fmt.Fprintf(b, "## PostgreSQL %d to %d\n\n%d extensions together, on %s. [Log](%s)%s\n\n| Extension | Before | After |\n|---|---|---|\n", x.From, x.To, len(x.Extensions), x.Date, x.Run, compression)
		for _, m := range x.Extensions {
			after := m.New
			if short(m.New) == short(m.Old) {
				after += " (no change)"
			}
			fmt.Fprintf(b, "| %s | %s | %s |\n", m.Name, m.Old, after)
		}
		b.WriteString("\n")
	}
	b.WriteString(`## What this does not show

- Packages can be older than the newest release. pgRouting, PostGIS and TimescaleDB lagged behind when this was written, so the newest package stood in for the version in the plan.
- pg_cron shows 1.6 before and after, because its SQL version hides the package version.
- PostgreSQL 16 to 17 uses the Apache edition of TimescaleDB, which has no compression.
- Citus and Spock need their own cluster setups and are [tested separately](../.github/workflows/distributed.yml).
- This is made-up data on one server without traffic. Rehearse with a copy of your own.
`)
	samePage(t, "tested-combinations", b.Bytes())
}
