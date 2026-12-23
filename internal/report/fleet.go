package report

import (
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/amgraber/pghop/internal/advise"
	"github.com/amgraber/pghop/internal/fleet"
)

type tally struct{ critical, high, other, overdue, accepted int }

func count(r *advise.Report) (t tally) {
	for _, f := range r.Findings {
		if f.Kind != "cve" && f.Kind != "bug" && f.Kind != "eol" && (f.Kind != "unknown" || f.Product != "PostgreSQL") {
			continue
		}
		if f.Accepted != "" {
			t.accepted++
			continue
		}
		switch f.Severity {
		case "critical":
			t.critical++
		case "high", "unrated":
			t.high++
		default:
			t.other++
		}
		if f.Overdue > 0 {
			t.overdue++
		}
	}
	return t
}

func partial(r *advise.Report) string {
	if len(r.Missing) > 0 {
		return "PARTIAL SCAN, "
	}
	return ""
}

func cleanFleet(f *fleet.Result) *fleet.Result {
	return copyClean(reflect.ValueOf(f)).Interface().(*fleet.Result)
}

func next(r *advise.Report) string {
	for _, f := range r.Findings {
		if f.Kind == "eol" {
			return "END OF LIFE since " + f.Released + ", so newer CVEs are not even counted. Plan a major upgrade."
		}
	}
	switch p := r.Plan; {
	case len(p.Blockers) > 0:
		return p.Blockers[0].Title
	case len(p.Steps) > 0:
		return p.Steps[0].Title
	}
	return "nothing"
}

// FleetText writes one line per cluster.
func FleetText(w io.Writer, f *fleet.Result) error {
	f = cleanFleet(f)
	b := &strings.Builder{}
	width := 7
	for _, c := range f.Clusters {
		width = max(width, len([]rune(c.Name)))
	}
	fmt.Fprintf(b, "%-*s  %-8s  %4s  %4s  %5s  %7s  NEXT\n", width, "CLUSTER", "VERSION", "CRIT", "HIGH", "OTHER", "OVERDUE")
	failed := 0
	for _, c := range f.Clusters {
		if c.Report == nil {
			failed++
			fmt.Fprintf(b, "%-*s  NOT CHECKED: %s\n", width, c.Name, c.Error)
			continue
		}
		t := count(c.Report)
		fmt.Fprintf(b, "%-*s  %-8s  %4d  %4d  %5d  %7d  %s%s\n", width, c.Name, c.Report.Version, t.critical, t.high, t.other, t.overdue, partial(c.Report), next(c.Report))
	}
	fmt.Fprintf(b, "\n%d clusters, %d not checked. Rules from %s. Run pghop check on one cluster for its full plan.\n", len(f.Clusters), failed, f.RulesAsOf)
	_, err := io.WriteString(w, b.String())
	return err
}

// Prometheus writes metrics for the node exporter's textfile collector.
func Prometheus(w io.Writer, f *fleet.Result) error {
	f = cleanFleet(f)
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	b := &strings.Builder{}
	head := func(name, help string) { fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name) }
	head("pghop_up", "1 if the cluster could be checked.")
	for _, c := range f.Clusters {
		up := 0
		if c.Report != nil {
			up = 1
		}
		fmt.Fprintf(b, "pghop_up{cluster=\"%s\"} %d\n", esc.Replace(c.Name), up)
	}
	head("pghop_findings", "Open CVEs, known bugs and end-of-life findings, without accepted ones.")
	for _, c := range f.Clusters {
		if c.Report != nil {
			t := count(c.Report)
			for _, x := range []struct {
				s string
				n int
			}{{"critical", t.critical}, {"high", t.high}, {"other", t.other}} {
				fmt.Fprintf(b, "pghop_findings{cluster=\"%s\",severity=\"%s\"} %d\n", esc.Replace(c.Name), x.s, x.n)
			}
		}
	}
	head("pghop_overdue", "Open findings past the policy's deadline.")
	for _, c := range f.Clusters {
		if c.Report != nil {
			fmt.Fprintf(b, "pghop_overdue{cluster=\"%s\"} %d\n", esc.Replace(c.Name), count(c.Report).overdue)
		}
	}
	if t, err := time.Parse(time.DateOnly, f.RulesAsOf); err == nil {
		head("pghop_rules_timestamp_seconds", "Date of the rules used.")
		fmt.Fprintf(b, "pghop_rules_timestamp_seconds %d\n", t.Unix())
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// controls says which requirement each part of the report can support. It is a help for the
// reader, not a legal reading.
var controls = [][3]string{
	{"Inventory", "Which database software and extensions run where", "PCI DSS 4.0.1 6.3.2; DORA RTS 2024/1774 Art. 10(2)(d); ISO/IEC 27001:2022 A.5.9"},
	{"Open findings", "Known vulnerabilities are identified and ranked", "PCI DSS 4.0.1 6.3.1; DORA RTS 2024/1774 Art. 10(2)(a)-(b); NIS2 Reg. 2024/2690 Annex 6.10; ISO/IEC 27001:2022 A.8.8"},
	{"Deadlines", "Fixes are installed within a set time", "PCI DSS 4.0.1 6.3.3; DORA RTS 2024/1774 Art. 10(4); NIS2 Reg. 2024/2690 Annex 6.6"},
	{"Accepted risks", "Skipped fixes are documented, owned and reviewed", "NIS2 Reg. 2024/2690 Annex 6.6.2; ISO/IEC 27001:2022 A.8.8"},
	{"Plans", "Patches are prepared and tested before use", "NIS2 Reg. 2024/2690 Annex 6.6.1; ISO/IEC 27001:2022 A.8.32"},
}

// Evidence writes a dated Markdown record for auditors.
func Evidence(w io.Writer, f *fleet.Result, now time.Time) error {
	f = cleanFleet(f)
	b := &strings.Builder{}
	md := strings.NewReplacer("|", `\|`, "<", "&lt;", "`", "'").Replace
	fmt.Fprintf(b, "# PostgreSQL vulnerability and patch report\n\nGenerated %s by pghop %s, with rules dated %s (SHA-256 `%s`).\n\n", f.Generated, md(f.Tool), f.RulesAsOf, f.RulesHash)
	b.WriteString("This report is evidence for a review. It does not certify compliance with any standard, and it covers PostgreSQL and its extensions only, not the operating system, the network or access control.\n\n")
	b.WriteString("## Summary\n\n| Cluster | PostgreSQL | Critical | High | Other | Overdue | Accepted | Scanned |\n|---|---|---|---|---|---|---|---|\n")
	for _, c := range f.Clusters {
		if c.Report == nil {
			fmt.Fprintf(b, "| %s | **not checked** | | | | | | %s |\n", md(c.Name), md(c.Error))
			continue
		}
		t := count(c.Report)
		fmt.Fprintf(b, "| %s | %s | %d | %d | %d | %d | %d | %s |\n", md(c.Name), c.Report.Version, t.critical, t.high, t.other, t.overdue, t.accepted, partial(c.Report)+or(c.Report.Scanned, "unknown"))
	}
	fmt.Fprintf(b, "\n## Deadlines\n\nDays from the release of a fix: critical %d, high %d, unrated %d, medium %d, low %d. An end of life is overdue from its date.\n",
		f.Policy.Days["critical"], f.Policy.Days["high"], f.Policy.Days["unrated"], f.Policy.Days["medium"], f.Policy.Days["low"])
	if x := f.Policy.Expired(now); len(x) > 0 {
		b.WriteString("\n**Accepted risks past their date, counted as open again:**\n\n")
		for _, a := range x {
			fmt.Fprintf(b, "- %s, accepted by %s until %s\n", md(a.ID), md(a.Owner), a.Until)
		}
	}
	for _, c := range f.Clusters {
		fmt.Fprintf(b, "\n## %s\n\n", md(c.Name))
		if c.Report == nil {
			fmt.Fprintf(b, "Not checked: %s\n", md(c.Error))
			continue
		}
		r := c.Report
		fmt.Fprintf(b, "%s\n\n### Inventory\n\n| Component | Version | Databases |\n|---|---|---|\n", md(r.Server))
		for _, i := range r.Inventory {
			fmt.Fprintf(b, "| %s | %s | %s |\n", md(i.Name), md(i.Version), md(strings.Join(i.Databases, ", ")))
		}
		b.WriteString("\n### Findings\n\n")
		n := 0
		for _, x := range r.Findings {
			if x.Kind == "update" {
				continue
			}
			if n++; n == 1 {
				b.WriteString("| ID | Component | Severity | CVSS | Fixed in | Fix released | Due | Status |\n|---|---|---|---|---|---|---|---|\n")
			}
			status := "open"
			switch {
			case x.Accepted != "":
				status = "accepted: " + x.Accepted
			case x.Overdue > 0:
				status = fmt.Sprintf("**overdue by %d days**", x.Overdue)
			}
			score := ""
			if x.CVSS > 0 {
				score = fmt.Sprintf("%.1f", x.CVSS)
			}
			fmt.Fprintf(b, "| %s | %s %s | %s | %s | %s | %s | %s | %s |\n", md(or(x.ID, x.Title)), md(x.Product), md(x.Installed), x.Severity, score, x.FixedIn, x.Released, x.Due, md(status))
		}
		if n == 0 {
			b.WriteString("None.\n")
		}
		fmt.Fprintf(b, "\n### Plan\n\n%s to %s, %d steps, %d things to resolve first. First: %s\n\n### Limits of this scan\n\n", r.Plan.From, r.Plan.Target, len(r.Plan.Steps), len(r.Plan.Blockers), md(next(r)))
		for _, x := range r.Notes {
			fmt.Fprintf(b, "- %s\n", md(x))
		}
	}
	b.WriteString("\n## Where this can help\n\nWhich control each part can support. Check the mapping with your auditor.\n\n| Part | Shows | Related requirements |\n|---|---|---|\n")
	for _, c := range controls {
		fmt.Fprintf(b, "| %s | %s | %s |\n", c[0], c[1], c[2])
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
