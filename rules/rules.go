// Package rules holds the release, CVE, bug and upgrade knowledge pghop works from.
package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/amgraber/pghop/version"
)

// Versions end up in commands people copy, so nothing but version characters is allowed.
// Citus adds a schema revision: 15.0-1.
var versionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*(-[0-9]+)?$`)

// Names from preload rules end up in a setting people copy.
var libraryRE = regexp.MustCompile(`^[a-z0-9_]+$`)

var catalogRE = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+|\(\))?$`)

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
	// MinorChanges are steps that belong to a minor release, before or after installing it.
	MinorChanges []MinorChange `yaml:"minor_changes"`
	// How is advice that applies to every update of this extension.
	How string `yaml:"how"`
	// Update says how to change versions when ALTER EXTENSION cannot: "recreate" always,
	// "recreate_major" when the new version is for another PostgreSQL major.
	Update string `yaml:"update"`
	// UpdateFirst means its library is named after its version, so once the package is
	// replaced nothing else works in the database until this extension is updated.
	UpdateFirst bool `yaml:"update_first"`
	// Preload is set for extensions that belong in shared_preload_libraries.
	Preload *Preload `yaml:"preload"`
	// Bridge means the same extension version must run on both sides of a major upgrade.
	Bridge bool `yaml:"bridge"`
	// Released maps a version to its release date, to tell how long a fix has been out.
	Released map[string]string `yaml:"released"`
	// Catalog lists system catalog names that went away or changed, per PostgreSQL major.
	Catalog []CatalogChange `yaml:"catalog"`
}

// Preload says where a library must stand in shared_preload_libraries.
type Preload struct {
	Library string   `yaml:"library"`
	First   bool     `yaml:"first"`
	Before  []string `yaml:"before"` // libraries that must come later
	Why     string   `yaml:"why"`
	Source  string   `yaml:"source"`
}

// CatalogChange names system columns ("pg_database.datlastsysoid"), whole relations and
// functions ("pg_start_backup()") that user views and functions may rely on.
type CatalogChange struct {
	Major   int      `yaml:"major"`
	Gone    []string `yaml:"gone"`
	Changed []string `yaml:"changed"`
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
	// Needs maps another extension to the lowest version this line works with.
	Needs map[string]string `yaml:"needs"`
	Notes string            `yaml:"notes"`
	// Package is the release to install when its SQL version (latest) does not name it.
	Package string `yaml:"package"`
}

// Install is the release to get from the package manager.
func (l Line) Install() string {
	if l.Package != "" {
		return l.Package
	}
	return l.Latest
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
	// Servers limits an extension's advisory to these PostgreSQL releases and later ones
	// on the same major. The extension must be fixed before PostgreSQL gets there.
	Servers []string `yaml:"servers"`
	// With limits it to databases that also have all these extensions.
	With []string `yaml:"with"`
}

// On reports whether the advisory applies to a server version.
func (a Advisory) On(server string) bool {
	for _, s := range a.Servers {
		if version.Major(s) == version.Major(server) && !version.Less(server, s) {
			return true
		}
	}
	return len(a.Servers) == 0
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

// MinorChange applies when a plan crosses one of the Fixed releases of PostgreSQL or an
// extension.
type MinorChange struct {
	ID         string   `yaml:"id"`
	Introduced string   `yaml:"introduced"` // extensions only: older versions are not concerned
	Fixed      []string `yaml:"fixed"`
	Level      string   `yaml:"level"` // before or after
	Settings   []string `yaml:"settings"`
	Probe      string   `yaml:"probe"`
	Title      string   `yaml:"title"`
	Action     string   `yaml:"action"`
	Source     string   `yaml:"source"`
}

// Probes are the only checks a rule may ask for. Rules never contain SQL, so a
// tampered rules store cannot run queries on a scanned server.
var Probes = map[string]bool{
	"gin": true, "gist_trgm": true, "btree_bpchar": true, "btree_gist_inet": true,
	"text_index": true, "text_index_non_libc": true, "fuzzystrmatch_index": true,
	"prepared_xacts": true, "closed_databases": true, "reg_columns": true, "aclitem_columns": true,
	"not_null_inheritance": true, "logical_slots": true, "standbys": true, "newline_names": true,
	"checksums_off": true, "gist": true, "brin": true, "btree_interval": true, "btree_gist_float": true, "ltree_index": true, "hnsw": true, "geography": true,
	"trgm_index": true, "invalid_indexes": true, "encoding_conversions": true, "postfix_operators": true, "old_polymorphics": true,
	"many_objects": true, "large_objects": true, "subscriptions": true, "subscriptions_not_ready": true, "subscriptions_no_origin": true,
	"origins": true, "slots_lost": true, "physical_slots": true, "patroni": true, "cloudnativepg": true, "pgbackrest": true, "wal_archiving": true,
	"broken_databases": true, "tablespaces": true, "install_user": true, "build_sizes": true, "mule_databases": true, "alter_system": true, "extension_views": true, "partition_no_inherit": true, "third_party": true, "custom_output_plugins": true, "patroni_logical_slots": true, "postgis_topology": true, "pg_partman_bgw": true, "spgist_postgis": true, "hypercore_tables": true,
}

// Libs are the system libraries whose version pghop can read from the server.
var Libs = map[string]bool{"geos": true}

// Set is every loaded rules file.
type Set struct {
	Postgres   *Doc
	Extensions []*Doc
}

// LineOf names the release line of a version. Products number their lines differently:
// pgaudit has 1.7 for PostgreSQL 15 but 16 for PostgreSQL 16.
func (d *Doc) LineOf(v string) string {
	best := ""
	for _, l := range d.Lines {
		if len(l.Line) > len(best) && (v == l.Line || strings.HasPrefix(v, l.Line+".") || strings.HasPrefix(v, l.Line+"-")) {
			best = l.Line
		}
	}
	if best != "" {
		return best
	}
	if d.Extension == "" {
		return version.Line(v, 1)
	}
	return version.Line(v, 2)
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

// Decode reads YAML strictly. The library can panic on malformed input, and a bad file must
// be an error, not a crash.
func Decode(body []byte, v any) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("malformed YAML: %v", p)
		}
	}()
	return yaml.NewDecoder(bytes.NewReader(body), yaml.Strict()).Decode(v)
}

// Parse strictly decodes and validates one rules file.
func Parse(body []byte) (*Doc, error) {
	var d Doc
	if err := Decode(body, &d); err != nil {
		return nil, err
	}
	if d.Product == "" || len(d.Lines) == 0 {
		return nil, fmt.Errorf("product and lines are required")
	}
	if _, err := time.Parse("2006-01-02", d.AsOf); err != nil {
		return nil, fmt.Errorf("%s: as_of: %w", d.Product, err)
	}
	for _, l := range d.Lines {
		if !versionRE.MatchString(l.Latest) || (l.Package != "" && !versionRE.MatchString(l.Package)) {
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
	if p := d.Preload; p != nil {
		if (p.First || len(p.Before) > 0) && (p.Why == "" || p.Source == "") {
			return nil, fmt.Errorf("%s: a preload order needs why and source", d.Product)
		}
		for _, n := range append([]string{p.Library}, p.Before...) {
			if !libraryRE.MatchString(n) {
				return nil, fmt.Errorf("%s: bad library name %q", d.Product, n)
			}
		}
	}
	for _, l := range d.Lines {
		for n, v := range l.Needs {
			if !libraryRE.MatchString(n) || !versionRE.MatchString(v) {
				return nil, fmt.Errorf("%s %s: bad needs entry %q", d.Product, l.Line, n)
			}
		}
	}
	switch d.Update {
	case "", "recreate", "recreate_major":
	default:
		return nil, fmt.Errorf("%s: unknown update %q", d.Product, d.Update)
	}
	for v, day := range d.Released {
		if _, err := time.Parse(time.DateOnly, day); err != nil || !versionRE.MatchString(v) {
			return nil, fmt.Errorf("%s: bad release date %q for %q", d.Product, day, v)
		}
	}
	for _, c := range d.Catalog {
		for _, n := range append(append([]string{}, c.Gone...), c.Changed...) {
			if !catalogRE.MatchString(n) {
				return nil, fmt.Errorf("%s: bad catalog name %q", d.Product, n)
			}
		}
	}
	seen := map[string]bool{}
	for _, a := range append(append([]Advisory{}, d.CVEs...), d.Bugs...) {
		if a.ID == "" || a.Title == "" || len(a.Fixed) == 0 {
			return nil, fmt.Errorf("%s: advisory %q needs id, title and fixed", d.Product, a.ID)
		}
		// Scores have one decimal. Anything else would be rounded, perhaps down to no score at all.
		if t := math.Round(a.CVSS*10) / 10; t != a.CVSS || t < 0 || t > 10 {
			return nil, fmt.Errorf("%s: %s has CVSS %v", d.Product, a.ID, a.CVSS)
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("%s: duplicate advisory %s", d.Product, a.ID)
		}
		seen[a.ID] = true
		if a.Source == "" && d.CVEsSource == "" {
			return nil, fmt.Errorf("%s: %s has no source", d.Product, a.ID)
		}
		for _, v := range append(append([]string{a.Introduced}, a.Fixed...), a.Servers...) {
			if v != "" && !versionRE.MatchString(v) {
				return nil, fmt.Errorf("%s: %s has a bad version %q", d.Product, a.ID, v)
			}
		}
	}
	for _, c := range d.MinorChanges {
		if c.ID == "" || c.Title == "" || c.Source == "" || len(c.Fixed) == 0 || (c.Level != "before" && c.Level != "after") {
			return nil, fmt.Errorf("%s: minor change %q needs id, title, source, fixed and a level of before or after", d.Product, c.ID)
		}
		for _, v := range append([]string{c.Introduced}, c.Fixed...) {
			if v != "" && !versionRE.MatchString(v) {
				return nil, fmt.Errorf("%s: %s has a bad version %q", d.Product, c.ID, v)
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
	}
	for _, c := range d.MajorChanges {
		probe(c.ID, c.Probe)
	}
	for _, c := range d.MinorChanges {
		probe(c.ID, c.Probe)
	}
	for i := 1; i < len(d.Lines); i++ {
		if !version.Less(d.Lines[i].Latest, d.Lines[i-1].Latest) {
			out = append(out, fmt.Errorf("%s: line %s must come before %s", d.Product, d.Lines[i].Line, d.Lines[i-1].Line))
		}
	}
	return out
}

// Hash identifies a set of rules files, so a report can say exactly what it was checked against.
func Hash(files map[string][]byte) string {
	names := make([]string, 0, len(files))
	for n := range files {
		if !strings.HasPrefix(n, "_") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s %d\n", n, len(files[n]))
		h.Write(files[n])
	}
	return hex.EncodeToString(h.Sum(nil))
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
