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
	b.WriteString("# Supported extensions\n\n<!-- Written by: go test ./rules -run ExtensionsPage -update -->\n\n")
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
	const page = "../docs/extensions.md"
	if *updatePage {
		if err := os.WriteFile(page, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, _ := os.ReadFile(page)
	if !bytes.Equal(bytes.ReplaceAll(have, []byte("\r\n"), []byte("\n")), b.Bytes()) {
		t.Error("docs/extensions.md is out of date; run: go test ./rules -run ExtensionsPage -update")
	}
}
