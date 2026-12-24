// Package report renders results for people.
package report

import (
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode"

	"github.com/amgraber/pghop/internal/advise"
	"github.com/amgraber/pghop/version"
)

const topCVEs = 5

// Text writes a terminal report. all lists every CVE instead of the worst few.
func Text(w io.Writer, r *advise.Report, all bool) error {
	r = clean(r)
	b := &strings.Builder{}
	fmt.Fprintf(b, "PostgreSQL %s\n", r.Version)
	var exts, server, serverCVEs []advise.Finding
	for _, f := range r.Findings {
		switch {
		case f.Product != "PostgreSQL" && f.Product != "":
			exts = append(exts, f)
		case f.Kind == "cve":
			serverCVEs = append(serverCVEs, f)
		default:
			server = append(server, f)
		}
	}
	together(b, r.Together)
	if len(exts) > 0 {
		b.WriteString("\nPROBLEMS IN YOUR EXTENSIONS\n")
		findings(b, exts, all)
	}
	if len(serverCVEs)+len(server) > 0 {
		b.WriteString("\nPOSTGRESQL ITSELF\n")
	}
	if n := len(serverCVEs); n > 0 {
		fixed := ""
		for _, f := range serverCVEs {
			if version.Less(fixed, f.FixedIn) {
				fixed = f.FixedIn
			}
		}
		fmt.Fprintf(b, "  %d known CVEs, all fixed in %s. The worst is %s", n, fixed, serverCVEs[0].ID)
		if serverCVEs[0].CVSS > 0 {
			fmt.Fprintf(b, " (%.1f)", serverCVEs[0].CVSS)
		}
		b.WriteString(".")
		if !all {
			b.WriteString(" --all lists them.")
		}
		b.WriteString("\n")
		if all {
			findings(b, serverCVEs, all)
		}
	}
	findings(b, server, all)

	if r.Plan.Then == nil {
		plan(b, "PLAN", &r.Plan)
	} else {
		b.WriteString("\nTwo upgrades are needed: an extension you use has no release that runs on both versions.\n")
		plan(b, "PLAN 1 OF 2", &r.Plan)
		plan(b, "PLAN 2 OF 2", r.Plan.Then)
	}
	b.WriteString("\nNOTES\n")
	for _, n := range r.Notes {
		fmt.Fprintf(b, "  - %s\n", n)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Combination writes the answer for extensions that were only named.
func Combination(w io.Writer, major int, t *advise.Together, fs []advise.Finding) error {
	r := clean(&advise.Report{Together: t, Findings: fs})
	b := &strings.Builder{}
	fmt.Fprintf(b, "PostgreSQL %d\n", major)
	together(b, r.Together)
	if len(r.Together.Preload) > 1 {
		fmt.Fprintf(b, "\nLOAD ORDER\n  shared_preload_libraries = '%s'\n", strings.Join(r.Together.Preload, ", "))
	}
	if len(r.Findings) > 0 {
		b.WriteString("\nPROBLEMS IN THE VERSIONS YOU NAMED\n")
		findings(b, r.Findings, true)
	}
	b.WriteString("\nThis looks only at versions. Run pghop check against the database for the full plan.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// together writes the table of releases that work side by side.
func together(b *strings.Builder, t *advise.Together) {
	if t == nil || len(t.Rows)+len(t.Unknown) == 0 {
		return
	}
	b.WriteString("\nYOUR EXTENSIONS TOGETHER\n")
	if len(t.Rows) > 0 {
		what := "They all have"
		if len(t.Rows) == 1 {
			what = "It has"
		}
		if t.Highest > 0 {
			fmt.Fprintf(b, "  %s a release for PostgreSQL %d. The release to be on, for each version:\n\n", what, t.Highest)
		} else {
			b.WriteString("  There is no PostgreSQL version from yours on that all of them support:\n\n")
		}
		table := [][]string{{"", "installed"}}
		for i, f := range t.Rows[0].Fits {
			h := fmt.Sprintf("PG %d", f.Postgres)
			if i == 0 {
				h += " (now)"
			}
			table[0] = append(table[0], h)
		}
		during, via := false, false
		for _, x := range t.Rows {
			row := []string{x.Name, x.Installed}
			if x.Installed == "" {
				row[1] = "?"
			}
			for _, f := range x.Fits {
				c := f.Release
				switch {
				case c == "":
					c = "none"
				case f.Via > 0:
					c, via = fmt.Sprintf("%s (via %d)", c, f.Via), true
				case f.During:
					c, during = c+" *", true
				}
				row = append(row, c)
			}
			table = append(table, row)
		}
		grid(b, table)
		if during {
			b.WriteString("\n  * No release runs on both your PostgreSQL and that one, so it changes during the upgrade.\n")
		}
		if via {
			b.WriteString("\n  via: takes two upgrades, with a stop at that version.\n")
		}
	}
	if len(t.Holding) > 0 {
		b.WriteString("\n  What holds you back:\n")
		for _, h := range t.Holding {
			fmt.Fprintf(b, "    PostgreSQL %d: %s, %s\n", h.Postgres, h.Extension, h.Reason)
		}
	}
	if len(t.Unknown) > 0 {
		fmt.Fprintf(b, "\n  Not covered, check these yourself: %s\n", strings.Join(t.Unknown, ", "))
	}
	switch {
	case t.Tested != nil:
		fmt.Fprintf(b, "\n  Tested: pghop's CI upgraded these together from PostgreSQL %d to %d on %s.\n", t.Tested.From, t.Tested.To, t.Tested.Date)
	case len(t.Rows) > 1:
		b.WriteString("\n  pghop's CI has not upgraded exactly these together, so rehearse on a copy.\n")
	}
}

func grid(b *strings.Builder, table [][]string) {
	width := make([]int, len(table[0]))
	for _, row := range table {
		for i, c := range row {
			width[i] = max(width[i], len(c))
		}
	}
	for _, row := range table {
		line := "   "
		for i, c := range row {
			line += fmt.Sprintf(" %-*s ", width[i], c)
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
}

func findings(b *strings.Builder, fs []advise.Finding, all bool) {
	cves := 0
	for _, f := range fs {
		if f.Kind == "cve" {
			if cves++; cves > topCVEs && !all {
				continue
			}
			score := ""
			if f.CVSS > 0 {
				score = fmt.Sprintf(" %.1f", f.CVSS)
			}
			fmt.Fprintf(b, "  [%s%s] %s: %s, %s", f.Severity, score, f.Product, f.ID, f.Title)
			if f.Component == "client" {
				b.WriteString(" [client tools]")
			}
			if f.FixedIn != "" {
				fmt.Fprintf(b, " (fixed in %s)", f.FixedIn)
			}
			b.WriteString("\n")
			continue
		}
		fmt.Fprintf(b, "  [%s] %s: %s", f.Severity, f.Product, f.Title)
		if f.FixedIn != "" {
			fmt.Fprintf(b, " (%s -> %s)", f.Installed, f.FixedIn)
		}
		b.WriteString("\n")
		if f.Action != "" {
			fmt.Fprintf(b, "      %s\n", f.Action)
		}
		objects(b, f.Objects)
	}
	if cves > topCVEs && !all {
		fmt.Fprintf(b, "  ... and %d more CVEs in extensions (use --all)\n", cves-topCVEs)
	}
}

func plan(b *strings.Builder, name string, p *advise.Plan) {
	fmt.Fprintf(b, "\n%s: %s -> %s\n", name, p.From, p.Target)
	if len(p.Blockers) > 0 {
		b.WriteString("\n  RESOLVE FIRST\n")
		for _, s := range p.Blockers {
			step(b, "  ! ", s)
		}
	}
	if len(p.Steps) == 0 && len(p.Blockers) == 0 {
		b.WriteString("  Nothing to do.\n")
	}
	phase := ""
	names := map[string]string{"now": "NOW", "before": "BEFORE THE MAJOR UPGRADE", "upgrade": "MAJOR UPGRADE", "after": "AFTER", "later": "LATER, OPTIONAL"}
	for i, s := range p.Steps {
		if s.Phase != phase {
			phase = s.Phase
			fmt.Fprintf(b, "\n  %s\n", names[phase])
		}
		step(b, fmt.Sprintf("  %d. ", i+1), s)
	}
	if len(p.Review) > 0 {
		b.WriteString("\n  CHECK YOUR CONFIG AND CODE FOR\n")
		for _, s := range p.Review {
			step(b, "  - ", s)
		}
	}
}

func step(b *strings.Builder, mark string, s advise.Step) {
	fmt.Fprintf(b, "%s%s\n", mark, s.Title)
	if s.Detail != "" {
		fmt.Fprintf(b, "      %s\n", s.Detail)
	}
	for _, c := range s.Commands {
		fmt.Fprintf(b, "      %s\n", c)
	}
	objects(b, s.Objects)
	if s.Source != "" {
		fmt.Fprintf(b, "      %s\n", s.Source)
	}
}

func objects(b *strings.Builder, objs []string) {
	for i, o := range objs {
		if i == 10 {
			fmt.Fprintf(b, "      * ... and %d more (see --format json)\n", len(objs)-i)
			return
		}
		fmt.Fprintf(b, "      * %s\n", o)
	}
}

// clean returns a copy with control and text-direction characters replaced. Names come from
// the scanned database and text from the rules, and neither may move the cursor or fake a line.
func clean(r *advise.Report) *advise.Report {
	return copyClean(reflect.ValueOf(r)).Interface().(*advise.Report)
}

func copyClean(v reflect.Value) reflect.Value {
	out := reflect.New(v.Type()).Elem()
	switch v.Kind() {
	case reflect.String:
		out.SetString(strings.Map(func(c rune) rune {
			if unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c) {
				return '?'
			}
			return c
		}, v.String()))
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out.Set(reflect.New(v.Type().Elem()))
		out.Elem().Set(copyClean(v.Elem()))
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				out.Field(i).Set(copyClean(v.Field(i)))
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out.Set(reflect.MakeSlice(v.Type(), v.Len(), v.Len()))
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(copyClean(v.Index(i)))
		}
	default:
		return v
	}
	return out
}
