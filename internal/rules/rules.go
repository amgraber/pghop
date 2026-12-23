// Package rules holds the release, CVE, bug and upgrade knowledge pghop works from.
package rules

import (
	"bytes"
	"fmt"
	"time"

	"github.com/goccy/go-yaml"
)

// Doc is one product's rules file.
type Doc struct {
	Product      string        `yaml:"product"`
	Extension    string        `yaml:"extension"`
	Family       []string      `yaml:"family"`
	AsOf         string        `yaml:"as_of"`
	Coverage     string        `yaml:"coverage"`
	Lines        []Line        `yaml:"lines"`
	LinesSource  string        `yaml:"lines_source"`
	UpdateSQL    string        `yaml:"update_sql"`
	Bundled      []string      `yaml:"bundled"`
	Bugs         []Advisory    `yaml:"bugs"`
	CVEs         []Advisory    `yaml:"cves"`
	CVEsSource   string        `yaml:"cves_source"`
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

// MajorChange applies when an upgrade crosses into Major.
type MajorChange struct {
	Major     int    `yaml:"major"`
	ID        string `yaml:"id"`
	Level     string `yaml:"level"` // blocker, before, after or review
	Extension string `yaml:"extension"`
	Probe     string `yaml:"probe"`
	Title     string `yaml:"title"`
	Action    string `yaml:"action"`
	Source    string `yaml:"source"`
}

// Probes are the only checks a rule may ask for. Rules never contain SQL, so a
// tampered rules store cannot run queries on a scanned server.
var Probes = map[string]bool{
	"gin": true, "gist_trgm": true, "btree_bpchar": true, "btree_gist_inet": true,
	"text_index": true, "text_index_non_libc": true, "fuzzystrmatch_index": true,
	"checksums_off": true, "hnsw": true, "geography": true,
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
		if a.Probe != "" && !Probes[a.Probe] {
			return nil, fmt.Errorf("%s: %s uses unknown probe %q", d.Product, a.ID, a.Probe)
		}
	}
	for _, c := range d.MajorChanges {
		if c.Probe != "" && !Probes[c.Probe] {
			return nil, fmt.Errorf("%s uses unknown probe %q", c.ID, c.Probe)
		}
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

// Build parses raw files into a Set.
func Build(files map[string][]byte) (*Set, error) {
	s := &Set{}
	for name, body := range files {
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
