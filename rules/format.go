package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/amgraber/pghop/version"
)

// Format writes a rules file in one fixed layout: one line per release line and CVE, so a
// change to one entry is a one-line diff. Parse(Format(d)) gives back d.
func Format(d *Doc) []byte {
	b := &bytes.Buffer{}
	field := func(k, v string) {
		if v != "" {
			fmt.Fprintf(b, "%s: %s\n", k, quote(v))
		}
	}
	field("product", d.Product)
	field("extension", d.Extension)
	if len(d.Family) > 0 {
		fmt.Fprintf(b, "family: %s\n", list(d.Family))
	}
	field("update", d.Update)
	field("how", d.How)
	if d.Bridge {
		b.WriteString("bridge: true\n")
	}
	if d.UpdateFirst {
		b.WriteString("update_first: true\n")
	}
	if p := d.Preload; p != nil {
		m := flow{}
		m.str("library", p.Library)
		if p.First {
			m.raw("first", "true")
		}
		m.list("before", p.Before)
		m.str("why", p.Why)
		m.str("source", p.Source)
		fmt.Fprintf(b, "preload: %s\n", m)
	}
	field("as_of", d.AsOf)
	field("coverage", d.Coverage)
	b.WriteString("\nlines:\n")
	for _, l := range d.Lines {
		m := flow{}
		m.str("line", l.Line)
		m.str("latest", l.Latest)
		m.str("package", l.Package)
		m.str("eol", l.EOL)
		if len(l.PG) == 2 {
			m.raw("pg", fmt.Sprintf("[%d, %d]", l.PG[0], l.PG[1]))
		}
		if v := l.Libs["geos"]; v != "" {
			m.raw("libs", "{geos: "+quote(v)+"}")
		}
		if len(l.Needs) > 0 {
			n := flow{}
			for _, x := range sortedKeys(l.Needs) {
				n.str(x, l.Needs[x])
			}
			m.raw("needs", n.String())
		}
		if l.Breaking {
			m.raw("breaking", "true")
		}
		m.list("drops", l.Drops)
		m.str("notes", l.Notes)
		fmt.Fprintf(b, "  - %s\n", m)
	}
	field("lines_source", d.LinesSource)
	if len(d.Released) > 0 {
		b.WriteString("\n# When each version came out, to tell how long a fix has been available.\nreleased:\n")
		vs := make([]string, 0, len(d.Released))
		for v := range d.Released {
			vs = append(vs, v)
		}
		sort.Slice(vs, func(i, j int) bool {
			if c := version.Compare(vs[i], vs[j]); c != 0 {
				return c > 0
			}
			return vs[i] < vs[j] // "4.0" and "4.0.0" are equal, and map order is random
		})
		for _, v := range vs {
			fmt.Fprintf(b, "  %s: %s\n", quote(v), quote(d.Released[v]))
		}
	}
	if len(d.Bundled) > 0 {
		b.WriteString("\n# Extensions shipped with PostgreSQL itself. Their fixes arrive with the server packages.\nbundled:\n")
		for _, x := range d.Bundled {
			fmt.Fprintf(b, "  - %s\n", quote(x))
		}
	}
	if len(d.Bugs) > 0 {
		b.WriteString("\n# Known bugs that are not CVEs. \"probe\" names a check compiled into pghop, never SQL.\nbugs:\n")
		for _, a := range d.Bugs {
			block(b, a.pairs())
		}
	}
	if len(d.MinorChanges) > 0 {
		if d.Extension == "" {
			b.WriteString("\n# Steps that belong to installing a minor release.\nminor_changes:\n")
		} else {
			b.WriteString("\n# Steps for updates that pass one of these versions.\nminor_changes:\n")
		}
		for _, c := range d.MinorChanges {
			m := flow{}
			m.str("id", c.ID)
			m.list("fixed", c.Fixed)
			m.str("introduced", c.Introduced)
			m.str("level", c.Level)
			m.list("settings", c.Settings)
			m.str("probe", c.Probe)
			m.str("title", c.Title)
			m.str("action", c.Action)
			m.str("source", c.Source)
			block(b, m)
		}
	}
	if len(d.MajorChanges) > 0 {
		b.WriteString("\n# Things to handle when an upgrade crosses into a major version.\nmajor_changes:\n")
		for _, c := range d.MajorChanges {
			m := flow{}
			m.raw("major", strconv.Itoa(c.Major))
			if len(c.From) == 2 {
				m.raw("from", fmt.Sprintf("[%d, %d]", c.From[0], c.From[1]))
			}
			m.str("id", c.ID)
			m.str("level", c.Level)
			m.str("extension", c.Extension)
			m.list("settings", c.Settings)
			m.str("probe", c.Probe)
			m.str("title", c.Title)
			m.str("action", c.Action)
			m.str("source", c.Source)
			block(b, m)
		}
	}
	if len(d.Catalog) > 0 {
		b.WriteString("\n# System catalog names that went away or changed shape. Views that use them break.\ncatalog:\n")
		for _, c := range d.Catalog {
			m := flow{}
			m.raw("major", strconv.Itoa(c.Major))
			m.list("gone", c.Gone)
			m.list("changed", c.Changed)
			block(b, m)
		}
	}
	b.WriteString("\n")
	if d.CVEsFrom > 0 {
		fmt.Fprintf(b, "cves_from: %d\n", d.CVEsFrom)
	}
	field("cves_source", d.CVEsSource)
	if len(d.CVEs) > 0 {
		b.WriteString("cves:\n")
		for _, a := range d.CVEs {
			fmt.Fprintf(b, "  - %s\n", a.pairs())
		}
	}
	return b.Bytes()
}

func (a Advisory) pairs() flow {
	m := flow{}
	m.str("id", a.ID)
	if a.CVSS > 0 {
		m.raw("cvss", strconv.FormatFloat(a.CVSS, 'f', 1, 64))
	}
	m.str("severity", a.Severity)
	m.str("component", a.Component)
	m.str("module", a.Module)
	m.str("introduced", a.Introduced)
	m.list("fixed", a.Fixed)
	m.list("servers", a.Servers)
	m.list("with", a.With)
	m.list("unconfirmed", a.Unconfirmed)
	m.str("title", a.Title)
	m.str("probe", a.Probe)
	m.str("action", a.Action)
	m.str("source", a.Source)
	return m
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type flow [][2]string

func (f *flow) raw(k, v string) { *f = append(*f, [2]string{k, v}) }
func (f *flow) str(k, v string) {
	if v != "" {
		f.raw(k, quote(v))
	}
}
func (f *flow) list(k string, v []string) {
	if len(v) > 0 {
		f.raw(k, list(v))
	}
}
func (f flow) String() string {
	var out []string
	for _, p := range f {
		out = append(out, p[0]+": "+p[1])
	}
	return "{" + strings.Join(out, ", ") + "}"
}

func block(b *bytes.Buffer, f flow) {
	mark := "- "
	for _, p := range f {
		fmt.Fprintf(b, "  %s%s: %s\n", mark, p[0], p[1])
		mark = "  "
	}
}

func list(v []string) string {
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// quote writes a JSON string, which is also a YAML double-quoted string.
func quote(s string) string {
	b := &bytes.Buffer{}
	e := json.NewEncoder(b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}
