// Package report renders results for people.
package report

import (
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode"

	"github.com/amgraber/pghop/internal/advise"
)

const topCVEs = 5

// Text writes a terminal report. all lists every CVE instead of the worst few.
func Text(w io.Writer, r *advise.Report, all bool) error {
	r = clean(r)
	b := &strings.Builder{}
	fmt.Fprintf(b, "PostgreSQL %s\n", r.Version)
	var cves, rest []advise.Finding
	for _, f := range r.Findings {
		if f.Kind == "cve" {
			cves = append(cves, f)
		} else {
			rest = append(rest, f)
		}
	}
	fmt.Fprintf(b, "\nCVES: %d\n", len(cves))
	for i, f := range cves {
		if i == topCVEs && !all {
			fmt.Fprintf(b, "  ... and %d more (use --all)\n", len(cves)-i)
			break
		}
		score := "  - "
		if f.CVSS > 0 {
			score = fmt.Sprintf("%4.1f", f.CVSS)
		}
		fmt.Fprintf(b, "  %s  %-17s %s: %s", score, f.ID, f.Product, f.Title)
		if f.Component == "client" {
			b.WriteString(" [client tools]")
		}
		if f.FixedIn != "" {
			fmt.Fprintf(b, " (fixed in %s)", f.FixedIn)
		}
		b.WriteString("\n")
	}
	if len(rest) > 0 {
		b.WriteString("\nOTHER FINDINGS\n")
	}
	for _, f := range rest {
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
