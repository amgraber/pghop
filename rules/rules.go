// Package rules holds the release, CVE, bug and upgrade knowledge pghop works from.
package rules

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/amgraber/pghop/version"
)

// Versions end up in commands people copy, so nothing but version characters is allowed.
var versionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// Doc is one product's rules file.
type Doc struct {
	Product      string        `yaml:"product"`
	Extension    string        `yaml:"extension"`
	Family       []string      `yaml:"family"`
	AsOf         string        `yaml:"as_of"`
	Coverage     string        `yaml:"coverage"`
	Lines        []Line        `yaml:"lines"`
	LinesSource  string        `yaml:"lines_source"`
	Bundled      []string      `yaml:"bundled"`
	Bugs         []Advisory    `yaml:"bugs"`
	CVEs         []Advisory    `yaml:"cves"`
	CVEsSource   string        `yaml:"cves_source"`
	CVEsFrom     int           `yaml:"cves_from"` // lowest PostgreSQL major whose CVEs are tracked
	MajorChanges []MajorChange `yaml:"major_changes"`
}

// Line is a release line, newest first in the file.
type Line struct {
	Line     string `yaml:"line"`
	Latest   string `yaml:"latest"`
	EOL      string `yaml:"eol"`
	PG       []int  `yaml:"pg"` // lowest and highest supported PostgreSQL major
	Breaking bool   `yaml:"breaking"`
	// Libs holds the lowest version of each system library the line needs.
	Libs  map[string]string `yaml:"libs"`
	Drops []string          `yaml:"drops"`
	Notes string            `yaml:"notes"`
}

// Supports reports whether the line runs on a PostgreSQL major.
func (l Line) Supports(major int) bool {
	return len(l.PG) == 2 && major >= l.PG[0] && major <= l.PG[1]
}

// Advisory is a CVE or a known bug. Fixed lists the first fixed version per release line.
type Advisory struct {
	ID          string   `yaml:"id"`
	CVSS        float64  `yaml:"cvss"`
	Severity    string   `yaml:"severity"`
	Component   string   `yaml:"component"` // core, client or contrib
	Module      string   `yaml:"module"`
	Introduced  string   `yaml:"introduced"`
	Fixed       []string `yaml:"fixed"`
	Unconfirmed []string `yaml:"unconfirmed"` // lines whose fix status is not established
	Title       string   `yaml:"title"`
	Probe       string   `yaml:"probe"`
	Action      string   `yaml:"action"`
	Source      string   `yaml:"source"`
}

// MajorChange applies when an upgrade crosses into Major, or to every major upgrade when
// Major is 0. Extension, Settings and Probe narrow it to clusters that use the thing.
type MajorChange struct {
	Major     int      `yaml:"major"`
	From      []int    `yaml:"from"`     // lowest and highest major upgraded from, when it matters
	Settings  []string `yaml:"settings"` // server settings; any one set explicitly is a match
	ID        string   `yaml:"id"`
	Level     string   `yaml:"level"` // blocker, before, after or review
	Extension string   `yaml:"extension"`
	Probe     string   `yaml:"probe"`
	Title     string   `yaml:"title"`
	Action    string   `yaml:"action"`
	Source    string   `yaml:"source"`
}

// Probes are the only checks a rule may ask for. Rules never contain SQL, so a
// tampered rules store cannot run queries on a scanned server.
var Probes = map[string]bool{
	"gin": true, "gist_trgm": true, "btree_bpchar": true, "btree_gist_inet": true,
	"text_index": true, "text_index_non_libc": true, "fuzzystrmatch_index": true,
	"prepared_xacts": true, "closed_databases": true, "reg_columns": true, "aclitem_columns": true,
	"not_null_inheritance": true, "logical_slots": true, "standbys": true, "newline_names": true,
	"checksums_off": true, "gist": true, "brin": true, "btree_interval": true, "btree_gist_float": true, "ltree_index": true, "hnsw": true, "geography": true,
}

// Libs are the system libraries whose version pghop can read from the server.
var Libs = map[string]bool{"geos": true}

// Set is every loaded rules file.
type Set struct {
	Postgres   *Doc
	Extensions []*Doc
}

// ForExtension finds the rules covering an installed extension.
func (s *Set) ForExtension(name string) *Doc {
	for _, d := range s.Extensions {
		if d.Extension == name {
			return d
		}
		for _, f := range d.Family {
			if f == name {
				return d
			}
		}
	}
	return nil
}

// Bundled reports whether an extension ships with PostgreSQL.
func (s *Set) Bundled(name string) bool {
	for _, b := range s.Postgres.Bundled {
		if b == name {
			return true
		}
	}
	return false
}

// Parse strictly decodes and validates one rules file.
func Parse(body []byte) (*Doc, error) {
	var d Doc
	if err := yaml.NewDecoder(bytes.NewReader(body), yaml.Strict()).Decode(&d); err != nil {
		return nil, err
	}
	if d.Product == "" || len(d.Lines) == 0 {
		return nil, fmt.Errorf("product and lines are required")
	}
	if _, err := time.Parse("2006-01-02", d.AsOf); err != nil {
		return nil, fmt.Errorf("%s: as_of: %w", d.Product, err)
	}
	for _, l := range d.Lines {
		if !versionRE.MatchString(l.Latest) {
			return nil, fmt.Errorf("%s: bad version %q", d.Product, l.Latest)
		}
	}
	if d.Product != "postgres" {
		if d.Extension == "" {
			return nil, fmt.Errorf("%s: extension is required", d.Product)
		}
		for _, l := range d.Lines {
			if len(l.PG) != 2 || l.PG[0] > l.PG[1] {
				return nil, fmt.Errorf("%s %s: pg must be [lowest, highest]", d.Product, l.Line)
			}
			for lib := range l.Libs {
				if !Libs[lib] {
					return nil, fmt.Errorf("%s %s: unknown library %q", d.Product, l.Line, lib)
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, a := range append(append([]Advisory{}, d.CVEs...), d.Bugs...) {
		if a.ID == "" || a.Title == "" || len(a.Fixed) == 0 {
			return nil, fmt.Errorf("%s: advisory %q needs id, title and fixed", d.Product, a.ID)
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("%s: duplicate advisory %s", d.Product, a.ID)
		}
		seen[a.ID] = true
		if a.Source == "" && d.CVEsSource == "" {
			return nil, fmt.Errorf("%s: %s has no source", d.Product, a.ID)
		}
		for _, v := range append([]string{a.Introduced}, a.Fixed...) {
			if v != "" && !versionRE.MatchString(v) {
				return nil, fmt.Errorf("%s: %s has a bad version %q", d.Product, a.ID, v)
			}
		}
	}
	for _, c := range d.MajorChanges {
		switch c.Level {
		case "blocker", "before", "after", "review":
		default:
			return nil, fmt.Errorf("%s: unknown level %q", c.ID, c.Level)
		}
		if c.Source == "" {
			return nil, fmt.Errorf("%s has no source", c.ID)
		}
	}
	return &d, nil
}

// Lint reports mistakes that Parse lets through on purpose. An installed pghop can meet
// rules written for a newer one, so an unknown probe must not stop it. Rules authors
// should treat every one of these as an error.
func (d *Doc) Lint() []error {
	var out []error
	probe := func(id, p string) {
		if p != "" && !Probes[p] {
			out = append(out, fmt.Errorf("%s uses unknown probe %q", id, p))
		}
	}
	for _, a := range append(append([]Advisory{}, d.CVEs...), d.Bugs...) {
		probe(a.ID, a.Probe)
		if a.CVSS < 0 || a.CVSS > 10 {
			out = append(out, fmt.Errorf("%s has CVSS %v", a.ID, a.CVSS))
		}
	}
	for _, c := range d.MajorChanges {
		probe(c.ID, c.Probe)
	}
	for i := 1; i < len(d.Lines); i++ {
		if !version.Less(d.Lines[i].Latest, d.Lines[i-1].Latest) {
			out = append(out, fmt.Errorf("%s: line %s must come before %s", d.Product, d.Lines[i].Line, d.Lines[i-1].Line))
		}
	}
	return out
}

// Build parses raw files into a Set. Names that start with "_" are not rules and are skipped.
func Build(files map[string][]byte) (*Set, error) {
	s := &Set{}
	for name, body := range files {
		if strings.HasPrefix(name, "_") {
			continue
		}
		d, err := Parse(body)
		if err != nil {
			return nil, fmt.Errorf("rules %s: %w", name, err)
		}
		if d.Product == "postgres" {
			s.Postgres = d
		} else {
			s.Extensions = append(s.Extensions, d)
		}
	}
	if s.Postgres == nil {
		return nil, fmt.Errorf("no postgres rules found")
	}
	return s, nil
}
