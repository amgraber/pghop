// Package advise turns a snapshot and rules into findings and an upgrade plan.
package advise

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/rules"
	"github.com/amgraber/pghop/version"
)

// Finding is one thing the user should know about the running cluster.
type Finding struct {
	Kind      string   `json:"kind"` // cve, bug, update, eol, dependency, order, package, collation or unknown
	ID        string   `json:"id,omitempty"`
	Product   string   `json:"product"`
	Severity  string   `json:"severity"`
	CVSS      float64  `json:"cvss,omitempty"`
	Component string   `json:"component,omitempty"`
	Title     string   `json:"title"`
	Installed string   `json:"installed,omitempty"`
	FixedIn   string   `json:"fixed_in,omitempty"`
	Action    string   `json:"action,omitempty"`
	Objects   []string `json:"objects,omitempty"`
	Source    string   `json:"source,omitempty"`
	Released  string   `json:"released,omitempty"` // when FixedIn came out
	Due       string   `json:"due,omitempty"`      // Released plus what the policy allows
	Overdue   int      `json:"overdue_days,omitempty"`
	Accepted  string   `json:"accepted,omitempty"` // why the policy accepts this risk for now

	server bool // the bug only shows on certain PostgreSQL releases
}

// Step is one ordered action in the plan.
type Step struct {
	Phase    string   `json:"phase"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	Commands []string `json:"commands,omitempty"`
	Objects  []string `json:"objects,omitempty"`
	Source   string   `json:"source,omitempty"`
}

// Plan is the ordered path to Target. It is not safe to run while Blockers is non-empty.
type Plan struct {
	From     string `json:"from"`
	Target   string `json:"target"`
	Blockers []Step `json:"blockers,omitempty"`
	Steps    []Step `json:"steps"`
	Review   []Step `json:"review,omitempty"`
	// Then is a second upgrade, for when no extension release bridges the whole distance.
	Then *Plan `json:"then,omitempty"`
}

// Report is the full result.
type Report struct {
	Format    int    `json:"format"` // raised when a field changes meaning or goes away
	Server    string `json:"server"`
	Scanned   string `json:"scanned,omitempty"` // when the server was read
	RulesAsOf string `json:"rules_as_of"`
	Version   string `json:"version"`
	// Missing lists databases and checks that could not be read. The report says nothing about them.
	Missing   []string `json:"missing,omitempty"`
	Inventory []Item   `json:"inventory"`
	// Together is the combined view of all extensions.
	Together *Together `json:"together,omitempty"`
	Findings []Finding `json:"findings"`
	Plan     Plan      `json:"plan"`
	Notes    []string  `json:"notes,omitempty"`
}

// Item is one installed component.
type Item struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Databases []string `json:"databases,omitempty"`
}

type installed struct {
	name, version string
	pkg           string // the release, when version does not name it
	dbs           []string
	requires      []string
	libs          map[string]string
}

// Analyze builds the report. target is a PostgreSQL major, or 0 to choose one.
func Analyze(s *inspect.Snapshot, r *rules.Set, target int, now time.Time) (*Report, error) {
	major := version.Major(s.Version)
	line, ok := findLine(r.Postgres, strconv.Itoa(major))
	if !ok {
		return nil, fmt.Errorf("the rules have no data for PostgreSQL %d; update the rules", major)
	}
	exts := inOrder(s, r)
	rep := &Report{Format: 1, Server: s.FullVersion, Version: s.Version, Scanned: s.Taken, RulesAsOf: r.Postgres.AsOf}
	rep.Missing = append(slices.Clone(s.Skipped), s.Unchecked...)
	rep.Inventory = []Item{{Name: "PostgreSQL", Version: s.Version}}
	for _, e := range exts {
		rep.Inventory = append(rep.Inventory, Item{Name: e.name, Version: e.version, Databases: e.dbs})
	}
	rep.Findings = append(serverFindings(s, r, line, exts, now), extensionFindings(s, r, exts, exts)...)
	rep.Findings = append(rep.Findings, preloadFindings(s, r, exts)...)
	rep.Findings = append(append(rep.Findings, missingRequirements(s)...), collationFindings(s)...)
	for i := range rep.Findings {
		f := &rep.Findings[i]
		d := r.Postgres
		if f.Product != "PostgreSQL" {
			d = r.ForExtension(f.Product)
		}
		switch {
		case f.Kind == "eol":
			f.Released = line.EOL
		case d != nil:
			f.Released = d.Released[f.FixedIn]
		}
	}
	order(rep.Findings)
	if target == 0 {
		target = defaultTarget(s, r, exts, major)
	}
	if target < major {
		return nil, fmt.Errorf("target %d is older than the running major %d", target, major)
	}
	tline, ok := findLine(r.Postgres, strconv.Itoa(target))
	if !ok {
		return nil, fmt.Errorf("the rules have no data for PostgreSQL %d", target)
	}
	rep.Plan = route(s, r, exts, line, tline)
	if len(exts) > 0 {
		rep.Together = together(s, r, exts, target)
	}
	rep.Notes = notes(s, r, exts, now)
	return rep, nil
}

// order puts the worst first.
func order(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if Rank(a.Severity) != Rank(b.Severity) {
			return Rank(a.Severity) > Rank(b.Severity)
		}
		return a.CVSS > b.CVSS
	})
}

// way finds how to cross from one major to another: directly (mid is 0) or with a stop.
// It returns the extensions as they will be at the end. ok is false when neither works.
func way(s *inspect.Snapshot, r *rules.Set, exts []installed, src, dst int) (mid int, after []installed, ok bool) {
	direct, ok := bridge(s, r, exts, s.Version, src, dst)
	if ok {
		return 0, direct, true
	}
	for _, l := range r.Postgres.Lines {
		m := version.Major(l.Line)
		if m <= src || m >= dst {
			continue
		}
		first, ok := bridge(s, r, exts, s.Version, src, m)
		if !ok {
			continue
		}
		if after, ok = bridge(s, r, first, l.Latest, m, dst); ok {
			return m, after, true
		}
	}
	return 0, direct, false
}

// route plans one upgrade, or two when an extension needs a stop on the way: some must run
// the same version on both sides, and not every pair of majors has one that does.
func route(s *inspect.Snapshot, r *rules.Set, exts []installed, from, to rules.Line) Plan {
	src, dst := version.Major(from.Line), version.Major(to.Line)
	m, _, _ := way(s, r, exts, src, dst)
	if m == 0 {
		return plan(s, r, exts, from, to)
	}
	mid, _ := findLine(r.Postgres, strconv.Itoa(m))
	p := plan(s, r, exts, from, mid)
	// Extensions already moved in the first upgrade, and it rebuilt what needed rebuilding.
	after, _ := bridge(s, r, exts, s.Version, src, m)
	next := arrive(s, mid.Latest, after, preloadOrder(s, r, exts))
	then := route(next, r, inOrder(next, r), mid, to)
	p.Then = &then
	return p
}

// bridge reports whether every extension that needs the same version on both sides has one,
// and returns the extensions as they will be after that upgrade.
func bridge(s *inspect.Snapshot, r *rules.Set, exts []installed, server string, src, dst int) ([]installed, bool) {
	out, all := slices.Clone(exts), true
	for i, e := range out {
		d := r.ForExtension(e.name)
		if d == nil || src == dst {
			continue
		}
		l, shared, ok := pick(s, d, e, exts, server, src, dst)
		if d.Bridge && d.Extension == e.name && !shared {
			all = false
		}
		if ok && version.Less(e.version, l.Latest) && (d.Extension == e.name || d.Extension == "postgis") {
			out[i].version = l.Latest
		}
		if d.Extension == e.name && ok && brokenOn(s, d, l.Latest, line(r, dst)) != nil { // plan says to move on at once
			for _, n := range d.Lines {
				if n.Supports(dst) && version.Less(l.Latest, n.Latest) {
					if brokenOn(s, d, n.Latest, line(r, dst)) == nil {
						out[i].version = n.Latest
					}
					break
				}
			}
		}
	}
	return out, all
}

// arrive is the snapshot as it will look after the first of two upgrades.
func arrive(s *inspect.Snapshot, v string, exts []installed, order []string) *inspect.Snapshot {
	n := *s
	n.Version, n.Databases, n.Preload = v, nil, order // the first plan has put it right
	for _, d := range s.Databases {
		d.Extensions = slices.Clone(d.Extensions)
		for i := range d.Extensions {
			for _, e := range exts {
				if e.name == d.Extensions[i].Name && slices.Contains(e.dbs, d.Name) {
					d.Extensions[i].Version, d.Extensions[i].Package = e.version, ""
				}
			}
		}
		d.Collations = slices.Clone(d.Collations)
		for i := range d.Collations {
			d.Collations[i].Recorded = d.Collations[i].Actual
		}
		n.Databases = append(n.Databases, d)
	}
	return &n
}

// Rank orders severities. Unrated counts as high so it is never quietly ignored.
func Rank(sev string) int {
	switch sev {
	case "critical":
		return 4
	case "high", "unrated":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func severity(a rules.Advisory) string {
	switch {
	case a.Severity != "":
		return a.Severity
	case a.CVSS >= 9:
		return "critical"
	case a.CVSS >= 7:
		return "high"
	case a.CVSS >= 4:
		return "medium"
	case a.CVSS > 0:
		return "low"
	}
	return "unrated"
}

type status int

const (
	notAffected status = iota
	affected
	unconfirmed
	hidden // depends on the package, which the version does not show
)

// real is the release to judge: the package if it is known for sure.
func (e installed) real() string {
	if e.pkg != "" && !strings.HasSuffix(e.pkg, "+") {
		return e.pkg
	}
	return e.version
}

// hides reports whether a version stands for several packages.
func hides(d *rules.Doc, v string) bool {
	return slices.ContainsFunc(d.Lines, func(l rules.Line) bool { return l.Package != "" && l.Latest == v })
}

// check decides whether version v of a product is affected, and which release fixes it.
func check(d *rules.Doc, a rules.Advisory, v string) (status, string) {
	if a.Introduced != "" && version.Less(v, a.Introduced) {
		return notAffected, ""
	}
	line := d.LineOf(v)
	for _, u := range a.Unconfirmed {
		if u == line {
			return unconfirmed, ""
		}
	}
	lowest := a.Fixed[0]
	for _, f := range a.Fixed {
		if d.LineOf(f) == line {
			if version.Less(v, f) {
				if hides(d, v) {
					return hidden, f
				}
				return affected, f
			}
			return notAffected, ""
		}
		if version.Less(f, lowest) {
			lowest = f
		}
	}
	// No fix on this line. PostgreSQL lists every affected major, so absence means
	// not affected. For extensions, an older line simply never got the fix.
	if d.Extension != "" && version.Less(v, lowest) {
		return affected, lowest
	}
	return notAffected, ""
}

func collect(s *inspect.Snapshot) []installed {
	idx := map[string]int{}
	var out []installed
	for _, d := range s.Databases {
		for _, e := range d.Extensions {
			k := e.Name + " " + e.Version
			i, ok := idx[k]
			if !ok {
				i = len(out)
				idx[k] = i
				out = append(out, installed{name: e.Name, version: e.Version, pkg: e.Package, requires: e.Requires, libs: e.Libs})
			}
			out[i].dbs = append(out[i].dbs, d.Name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name+out[i].version < out[j].name+out[j].version })
	return dependencyOrder(out)
}

// inOrder is the order to update the installed extensions in.
func inOrder(s *inspect.Snapshot, r *rules.Set) []installed {
	exts := collect(s)
	sort.SliceStable(exts, func(i, j int) bool { return updateFirst(r, exts[i]) && !updateFirst(r, exts[j]) })
	return exts
}

func updateFirst(r *rules.Set, e installed) bool {
	d := r.ForExtension(e.name)
	return d != nil && d.UpdateFirst
}

// dependencyOrder puts every extension after the ones it requires.
func dependencyOrder(exts []installed) []installed {
	out := make([]installed, 0, len(exts))
	seen := map[string]bool{}
	var visit func(name string)
	visit = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		for _, e := range exts {
			if e.name == name {
				for _, r := range e.requires {
					visit(r)
				}
			}
		}
		for _, e := range exts {
			if e.name == name {
				out = append(out, e)
			}
		}
	}
	for _, e := range exts {
		visit(e.name)
	}
	return out
}

// dependents lists installed extensions that need name, directly or not. Members of
// skip are updated together with name, so they are left out.
func dependents(exts []installed, name string, skip []string) []string {
	found := map[string]bool{name: true}
	for grew := true; grew; {
		grew = false
		for _, e := range exts {
			for _, r := range e.requires {
				if found[r] && !found[e.name] {
					found[e.name], grew = true, true
				}
			}
		}
	}
	delete(found, name)
	for _, s := range skip {
		delete(found, s)
	}
	var out []string
	for n := range found {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// tooOld lists libraries known to be older than the line needs. Unknown versions are
// not included; unknownLibs reports those.
func tooOld(l rules.Line, e installed) []string {
	var out []string
	for lib, need := range l.Libs {
		if have := e.libs[lib]; have != "" && version.Less(have, need) {
			out = append(out, lib)
		}
	}
	sort.Strings(out)
	return out
}

func unknownLibs(l rules.Line, e installed) []string {
	var out []string
	for lib, need := range l.Libs {
		if len(version.Parse(e.libs[lib])) == 0 {
			out = append(out, strings.ToUpper(lib)+" "+need+" or newer")
		}
	}
	sort.Strings(out)
	return out
}

func has(exts []installed, name string) bool {
	for _, e := range exts {
		if e.name == name {
			return true
		}
	}
	return false
}

func findLine(d *rules.Doc, name string) (rules.Line, bool) {
	for _, l := range d.Lines {
		if l.Line == name {
			return l, true
		}
	}
	return rules.Line{}, false
}

// both returns the names in want that are also in have.
func both(want, have []string) []string {
	var out []string
	for _, w := range want {
		for _, h := range have {
			if w == h {
				out = append(out, w)
			}
		}
	}
	return out
}

const newerRules = " (This pghop is too old to check whether it applies to you. Update pghop.)"

func known(probe string) bool { return probe == "" || rules.Probes[probe] }

// probe returns whether a named check hits, and the objects it found as db: index.
func probe(s *inspect.Snapshot, name string) (bool, []string) {
	if !known(name) {
		return true, nil // cannot check, so do not hide it
	}
	switch name {
	case "checksums_off":
		return !s.Checksums, nil
	case "third_party":
		return true, nil // the caller lists the extensions
	}
	out := append([]string(nil), s.Probes[name]...)
	for _, d := range s.Databases {
		key := name
		if name == "text_index_non_libc" {
			if !d.NonLibc {
				continue
			}
			key = "text_index"
		}
		for _, o := range d.Probes[key] {
			out = append(out, d.Name+": "+o)
		}
	}
	return len(out) > 0, out
}

func serverFindings(s *inspect.Snapshot, r *rules.Set, line rules.Line, exts []installed, now time.Time) []Finding {
	pg := r.Postgres
	var out []Finding
	if eol, err := time.Parse("2006-01-02", line.EOL); err == nil && now.After(eol) {
		out = append(out, Finding{Kind: "eol", Product: "PostgreSQL", Severity: "high", Installed: s.Version,
			Title:  fmt.Sprintf("PostgreSQL %s reached end of life on %s", line.Line, line.EOL),
			Action: "Plan a major upgrade. No more security fixes are released for it.", Source: pg.LinesSource})
	}
	if version.Less(s.Version, line.Latest) {
		out = append(out, Finding{Kind: "update", Product: "PostgreSQL", Severity: "low", Installed: s.Version, FixedIn: line.Latest,
			Title: "A newer minor release is available", Source: pg.LinesSource})
	}
	if objs := s.Probes["refused_output_plugins"]; len(objs) > 0 {
		out = append(out, Finding{Kind: "bug", ID: "PG-2026-08-PLUGINS", Product: "PostgreSQL", Severity: "high", Installed: s.Version, Objects: objs,
			Title:  "The server refuses the output plugins of these replication slots, so their consumers cannot read",
			Action: "Add the plugins to output_plugin_libraries, for example 'pgoutput, test_decoding, wal2json', and reload. WAL piles up until then.",
			Source: "https://www.postgresql.org/docs/release/18.6/"})
	}
	for _, a := range pg.CVEs {
		if a.Module != "" && !has(exts, a.Module) {
			continue
		}
		if st, fixed := check(pg, a, s.Version); st == affected {
			src := a.Source
			if src == "" {
				src = "https://www.postgresql.org/support/security/" + a.ID + "/"
			}
			out = append(out, Finding{Kind: "cve", ID: a.ID, Product: "PostgreSQL", Severity: severity(a), CVSS: a.CVSS,
				Component: a.Component, Title: a.Title, Installed: s.Version, FixedIn: fixed, Source: src})
		}
	}
	if version.Major(s.Version) < pg.CVEsFrom {
		out = append(out, Finding{Kind: "unknown", Product: "PostgreSQL", Severity: "unrated", Installed: s.Version,
			Title:  fmt.Sprintf("CVEs are not evaluated for PostgreSQL %s, which is too old for the rules", line.Line),
			Action: "Treat it as vulnerable.", Source: pg.CVEsSource})
	}
	return append(out, bugFindings(s, pg, "PostgreSQL", s.Version, exts)...)
}

// missingRequirements reports extensions whose update files on the server need an
// extension that is not installed. ALTER EXTENSION UPDATE would fail on them.
func missingRequirements(s *inspect.Snapshot) []Finding {
	var out []Finding
	for _, d := range s.Databases {
		have := map[string]bool{}
		for _, e := range d.Extensions {
			have[e.Name] = true
		}
		for _, e := range d.Extensions {
			if !version.Less(e.Version, e.Available) {
				continue
			}
			for _, r := range e.AvailableRequires {
				if !have[r] {
					out = append(out, Finding{Kind: "dependency", Product: e.Name, Severity: "medium", Installed: e.Version,
						Title:  fmt.Sprintf("Version %s needs the %s extension, which is not installed in %s", e.Available, r, d.Name),
						Action: fmt.Sprintf("Run CREATE EXTENSION %s in %s before updating %s.", r, d.Name, e.Name)})
				}
			}
		}
	}
	return out
}

func bugFindings(s *inspect.Snapshot, d *rules.Doc, product, v string, exts []installed) []Finding {
	var out []Finding
	for _, b := range d.Bugs {
		st, fixed := check(d, b, v)
		if st != affected || !b.On(s.Version) || slices.ContainsFunc(b.With, func(n string) bool { return !has(exts, n) }) {
			continue
		}
		var objs []string
		if b.Probe != "" {
			var hit bool
			if hit, objs = probe(s, b.Probe); !hit {
				continue
			}
		}
		if !known(b.Probe) {
			b.Action += newerRules
		}
		out = append(out, Finding{Kind: "bug", ID: b.ID, Product: product, Severity: severity(b), Title: b.Title,
			Installed: v, FixedIn: fixed, Action: b.Action, Objects: objs, Source: b.Source, server: len(b.Servers) > 0})
	}
	return out
}

// extensionFindings checks exts, in a cluster that has all of them.
func extensionFindings(s *inspect.Snapshot, r *rules.Set, exts, all []installed) []Finding {
	var out []Finding
	major := version.Major(s.Version)
	for _, e := range exts {
		d := r.ForExtension(e.name)
		if d == nil {
			if !r.Bundled(e.name) {
				out = append(out, Finding{Kind: "unknown", Product: e.name, Severity: "unrated", Installed: e.version,
					Title: "pghop has no rules for this extension", Action: "Check its release notes and CVEs yourself."})
			}
			continue
		}
		for _, a := range d.CVEs {
			owner := a.Module
			if owner == "" {
				owner = d.Extension
			}
			if owner != e.name {
				continue
			}
			f := Finding{Kind: "cve", ID: a.ID, Product: e.name, Severity: severity(a), CVSS: a.CVSS, Component: a.Component,
				Title: a.Title, Installed: e.version, Source: a.Source}
			f.Installed = e.real()
			switch st, fixed := check(d, a, e.real()); st {
			case affected:
				f.FixedIn = fixed
				out = append(out, f)
			case unconfirmed:
				f.Title += " (fix status on this release line is unconfirmed)"
				out = append(out, f)
			}
		}
		if e.name != d.Extension {
			continue
		}
		out = append(out, bugFindings(s, d, e.name, e.real(), all)...)
		if f := hiddenPackage(d, e); f != nil {
			out = append(out, *f)
		}
		for _, l := range d.Lines {
			if l.Supports(major) && (version.Less(e.version, l.Latest) || oldPackage(e, l)) {
				out = append(out, Finding{Kind: "update", Product: e.name, Severity: "low", Installed: e.real(), FixedIn: l.Install(),
					Title: "A newer release is available for this PostgreSQL version", Source: d.LinesSource})
				break
			}
		}
	}
	return out
}

// oldPackage reports a package that is behind although the SQL version is current.
func oldPackage(e installed, l rules.Line) bool {
	return e.version == l.Latest && l.Package != "" && e.real() != e.version && version.Less(e.pkg, l.Package)
}

// hiddenPackage gathers what depends on a package nobody can see from SQL into one finding,
// so that a patched server is not blamed for each of them.
func hiddenPackage(d *rules.Doc, e installed) *Finding {
	var old []string
	for _, a := range append(slices.Clone(d.CVEs), d.Bugs...) {
		if st, f := check(d, a, e.real()); st == hidden && (e.pkg == "" || version.Less(e.pkg, f)) {
			old = append(old, "before "+f+": "+a.Title)
		}
	}
	if len(old) == 0 {
		return nil
	}
	i := slices.IndexFunc(d.Lines, func(l rules.Line) bool { return l.Latest == e.version })
	return &Finding{Kind: "package", ID: "PACKAGE-" + e.name, Product: e.name, Severity: "low", Installed: e.version,
		Title:  fmt.Sprintf("Check that your package is %s, which SQL version %s does not show", d.Lines[i].Package, e.version),
		Action: "Ask your package manager, for example: dpkg -l | grep postgresql. Older packages have these problems:", Objects: old, Source: d.LinesSource}
}

// defaultTarget is the newest major that has had at least one minor release and that
// every extension with rules supports.
func defaultTarget(s *inspect.Snapshot, r *rules.Set, exts []installed, major int) int {
	for _, l := range r.Postgres.Lines {
		m := version.Major(l.Line)
		if m <= major {
			break
		}
		if p := version.Parse(l.Latest); len(p) < 2 || p[1] == 0 {
			continue
		}
		ok := true
		for _, e := range exts {
			if d := r.ForExtension(e.name); d != nil && d.Extension == e.name {
				if _, _, found := pick(s, d, e, exts, line(r, major), major, m); !found {
					ok = false
				}
			}
		}
		if ok {
			return m
		}
	}
	return major
}

// line is the newest minor release of a major.
func line(r *rules.Set, major int) string {
	l, _ := findLine(r.Postgres, strconv.Itoa(major))
	return l.Latest
}

// brokenOn returns the advisory that makes an extension release fail on a server release.
func brokenOn(s *inspect.Snapshot, d *rules.Doc, v, server string) *rules.Advisory {
	for i, b := range d.Bugs {
		if len(b.Servers) == 0 || !b.On(server) {
			continue
		}
		if hit, _ := probe(s, b.Probe); b.Probe != "" && !hit {
			continue
		}
		if st, _ := check(d, b, v); st == affected {
			return &d.Bugs[i]
		}
	}
	return nil
}

// pick chooses the extension release to be on when crossing from one major to another.
// shared is true when that release runs on both, which avoids changing two things at once.
func pick(s *inspect.Snapshot, d *rules.Doc, e installed, exts []installed, server string, from, to int) (l rules.Line, shared, found bool) {
	score := func(l rules.Line) int {
		n := 0
		if l.Supports(from) {
			n += 64
		}
		if brokenOn(s, d, l.Latest, server) == nil {
			n += 32
		}
		if len(tooOld(l, e)) == 0 {
			n += 16
		}
		if !vulnerable(d, l.Latest) {
			n += 8
		}
		if l.Line == d.LineOf(e.version) {
			n += 4
		}
		if version.Major(l.Latest) == version.Major(e.version) {
			n += 2
		}
		if !l.Breaking {
			n++
		}
		return n
	}
	best := -1
	for _, c := range d.Lines {
		if !c.Supports(to) || version.Less(c.Latest, e.version) || drops(c, exts) != "" {
			continue
		}
		if n := score(c); n > best {
			best, l, found = n, c, true
		}
	}
	return l, found && l.Supports(from), found
}

func drops(l rules.Line, exts []installed) string {
	for _, d := range l.Drops {
		if has(exts, d) {
			return d
		}
	}
	return ""
}

func plan(s *inspect.Snapshot, r *rules.Set, exts []installed, from, to rules.Line) Plan {
	src, dst := version.Major(from.Line), version.Major(to.Line)
	p := Plan{From: s.Version, Target: to.Latest}
	var post, optional []Step
	var packages []string
	early := map[string]bool{}
	for _, e := range exts { // extensions that would stop working on the newer minor release
		d := r.ForExtension(e.name)
		if d == nil || d.Extension != e.name || !version.Less(s.Version, from.Latest) {
			continue
		}
		b := brokenOn(s, d, e.version, from.Latest)
		if b == nil {
			continue
		}
		l, _, ok := pick(s, d, e, exts, from.Latest, src, dst)
		if !ok || !l.Supports(src) {
			if l, _, ok = pick(s, d, e, exts, from.Latest, src, src); !ok {
				continue
			}
		}
		if brokenOn(s, d, l.Latest, from.Latest) != nil {
			p.Blockers = append(p.Blockers, Step{Phase: "blocker", Title: fmt.Sprintf("No %s release for PostgreSQL %d works on %s", e.name, src, from.Latest),
				Detail: b.Title + ".", Source: b.Source})
			continue
		}
		early[e.name] = true
		p.Steps = append(p.Steps, crossings(s, d, e.version, l.Latest, "before", "now")...)
		p.Steps = append(p.Steps, Step{Phase: "now", Title: fmt.Sprintf("Update %s %s to %s before PostgreSQL itself", e.name, e.version, l.Install()),
			Detail: join(b.Title+".", d.How, l.Notes), Commands: update(d, l, e.dbs, true), Source: b.Source})
		p.Steps = append(p.Steps, crossings(s, d, e.version, l.Latest, "after", "now")...)
		p.Steps = append(p.Steps, followUps(s, d, e, exts, "now")...)
	}

	for _, f := range preloadFindings(s, r, exts) { // takes a restart, and a minor update brings one
		p.Steps = append(p.Steps, Step{Phase: "now", Title: "Change the load order: " + f.Title, Detail: f.Action, Source: f.Source})
	}
	if version.Less(s.Version, from.Latest) {
		p.Steps = append(p.Steps, minorSteps(s, r, exts, "before")...)
		p.Steps = append(p.Steps, Step{Phase: "now", Title: fmt.Sprintf("Update PostgreSQL %s to %s", s.Version, from.Latest),
			Detail: minorHow(s), Source: r.Postgres.LinesSource})
		p.Steps = append(p.Steps, minorSteps(s, r, exts, "after")...)
		for _, f := range bugFindings(s, r.Postgres, "PostgreSQL", s.Version, exts) {
			p.Steps = append(p.Steps, Step{Phase: "now", Title: "Then: " + f.Title, Detail: f.Action, Objects: f.Objects, Source: f.Source})
		}
	}
	// After the minor update, so an index hit by both problems is rebuilt only once.
	p.Steps = append(p.Steps, collationSteps(s)...)
	for _, e := range exts {
		d := r.ForExtension(e.name)
		if d == nil {
			if !r.Bundled(e.name) && dst > src {
				p.Blockers = append(p.Blockers, Step{Phase: "blocker", Title: fmt.Sprintf("Confirm %s supports PostgreSQL %d", e.name, dst),
					Detail: "pghop has no rules for it, so this plan cannot vouch for it. Installed in: " + strings.Join(e.dbs, ", ")})
			}
			continue
		}
		if d.Extension != e.name {
			continue
		}
		l, shared, ok := pick(s, d, e, exts, from.Latest, src, dst)
		if ok && !shared && d.Bridge && dst > src {
			p.Blockers = append(p.Blockers, Step{Phase: "blocker", Title: fmt.Sprintf("No %s release runs on both PostgreSQL %d and %d", e.name, src, dst),
				Detail: "It must be the same version on both sides of pg_upgrade, and no major in between solves it. Move the data with a dump or logical replication instead.", Source: d.LinesSource})
			continue
		}
		if !ok {
			p.Blockers = append(p.Blockers, Step{Phase: "blocker", Title: fmt.Sprintf("No known %s release works for PostgreSQL %d here", e.name, dst),
				Source: d.LinesSource})
			continue
		}
		if dst > src {
			packages = append(packages, e.name+" "+newest(e.version, l))
		}
		if version.Less(e.version, l.Latest) && !early[e.name] {
			for _, lib := range tooOld(l, e) {
				p.Steps = append(p.Steps, Step{Phase: phase(shared, src == dst), Title: fmt.Sprintf("Upgrade %s from %s to %s or newer", strings.ToUpper(lib), number(e.libs[lib]), l.Libs[lib]),
					Detail: fmt.Sprintf("%s %s needs it. This is a system library, so it usually means newer OS packages or a newer OS.", e.name, l.Latest), Source: d.LinesSource})
			}
			st := Step{Phase: "before", Title: fmt.Sprintf("Update %s %s to %s", e.name, e.version, l.Install()), Detail: join(d.How, l.Notes),
				Commands: update(d, l, e.dbs, shared), Source: d.LinesSource}
			if u := unknownLibs(l, e); len(u) > 0 {
				st.Detail = strings.TrimSpace(st.Detail + " Needs " + strings.Join(u, ", ") + ", which pghop could not read from this server.")
			}
			if deps := dependents(exts, e.name, d.Family); len(deps) > 0 {
				st.Detail = strings.TrimSpace(st.Detail + fmt.Sprintf(" These extensions need %s, so check they support %s: %s.", e.name, l.Latest, strings.Join(deps, ", ")))
			}
			if !shared {
				st.Phase = "after"
				st.Title += fmt.Sprintf(" on PostgreSQL %d", dst)
				st.Detail = strings.TrimSpace(fmt.Sprintf("No release covers both PostgreSQL %d and %d, so the version changes during the major upgrade. Rehearse this on a copy. %s", src, dst, st.Detail))
				// What has to happen first is done on the old server, while it still can be.
				p.Steps = append(p.Steps, crossings(s, d, e.version, l.Latest, "before", "before")...)
				post = append(append(post, st), crossings(s, d, e.version, l.Latest, "after", "after")...)
			} else {
				if dst == src {
					st.Phase = "now"
				}
				p.Steps = append(p.Steps, crossings(s, d, e.version, l.Latest, "before", st.Phase)...)
				p.Steps = append(append(p.Steps, st), crossings(s, d, e.version, l.Latest, "after", st.Phase)...)
			}
			if then := followUps(s, d, e, exts, st.Phase); shared {
				p.Steps = append(p.Steps, then...)
			} else {
				post = append(post, then...)
			}
		} else if oldPackage(e, l) {
			ph := "before"
			if dst == src {
				ph = "now"
			}
			p.Steps = append(p.Steps, Step{Phase: ph, Title: fmt.Sprintf("Update the %s package from %s to %s and restart PostgreSQL", e.name, e.pkg, l.Package),
				Detail: join("The SQL version stays the same, so there is no ALTER EXTENSION to run.", d.How), Source: d.LinesSource})
		}
		for _, n := range d.Lines {
			if !n.Supports(dst) || !version.Less(l.Latest, n.Latest) {
				continue
			}
			detail := n.Notes
			for _, lib := range tooOld(n, e) {
				detail += fmt.Sprintf(" Needs %s %s or newer; this server has %s.", strings.ToUpper(lib), n.Libs[lib], number(e.libs[lib]))
			}
			if x := drops(n, exts); x != "" {
				detail += fmt.Sprintf(" You use %s, so sort that out first.", x)
			}
			st := Step{Phase: "later", Title: fmt.Sprintf("Consider %s %s, separately from this upgrade", e.name, n.Install()),
				Detail: strings.TrimSpace(detail), Source: d.LinesSource}
			if b := brokenOn(s, d, l.Latest, to.Latest); b != nil && dst > src && brokenOn(s, d, n.Latest, to.Latest) == nil {
				st.Phase, st.Title = "after", fmt.Sprintf("Then update %s to %s right away", e.name, n.Install())
				st.Detail, st.Commands = join(b.Title+".", d.How, detail), update(d, n, e.dbs, true)
			} else if ids := fixes(d, l.Latest, n.Latest); len(ids) > 0 {
				st.Title = fmt.Sprintf("Then update %s to %s, which fixes %d more CVEs", e.name, n.Install(), len(ids))
				st.Detail, st.Objects = join(d.How, detail), ids
				if n.Supports(src) && dst == src {
					st.Phase = "now"
				} else if dst > src {
					st.Phase = "after"
				}
			}
			at := l.Latest
			if version.Less(at, e.version) {
				at = e.version
			}
			steps := append(append(crossings(s, d, at, n.Latest, "before", st.Phase), st), crossings(s, d, at, n.Latest, "after", st.Phase)...)
			switch st.Phase {
			case "later":
				optional = append(optional, steps...)
			case "after":
				post = append(post, steps...)
			default:
				p.Steps = append(p.Steps, steps...)
			}
			break
		}
	}
	if dst == src {
		p.Steps = append(p.Steps, optional...)
		return p
	}

	for _, c := range r.Postgres.MajorChanges {
		if c.Major != 0 && (c.Major <= src || c.Major > dst) {
			continue
		}
		if len(c.From) == 2 && (src < c.From[0] || src > c.From[1]) {
			continue
		}
		if c.Extension != "" && !has(exts, c.Extension) {
			continue
		}
		var objs []string
		if len(c.Settings) > 0 {
			if objs = both(c.Settings, s.Settings); len(objs) == 0 {
				continue
			}
		}
		if c.Probe != "" {
			var hit bool
			if hit, objs = probe(s, c.Probe); !hit {
				continue
			}
		}
		if !known(c.Probe) {
			c.Action += newerRules
		}
		action := c.Action
		if deps := dependents(exts, c.Extension, nil); c.Extension != "" && len(deps) > 0 {
			action += " These need it and must go first: " + strings.Join(deps, ", ") + "."
		}
		if objs = p.leaveToExtensions(s, r, exts, c, objs); objs != nil && len(objs) == 0 {
			continue
		}
		st := Step{Phase: c.Level, Title: c.Title, Detail: action, Objects: objs, Source: c.Source}
		switch c.Level {
		case "blocker":
			p.Blockers = append(p.Blockers, st)
		case "before":
			p.Steps = append(p.Steps, st)
		case "after":
			post = append(post, st)
		default:
			p.Review = append(p.Review, st)
		}
	}

	blockers, before, review := catalogSteps(s, r, src, dst)
	p.Blockers = append(p.Blockers, blockers...)
	p.Steps = append(p.Steps, before...)
	p.Review = append(p.Review, review...)

	if n := collationIndexes(s); n > 0 {
		p.Steps = append(p.Steps, Step{Phase: "before", Title: "Keep the same glibc and ICU versions on the new server, or plan to rebuild text indexes",
			Detail: fmt.Sprintf("%d indexes sort text with these libraries. If a version changes, rebuild them before the application reconnects. Run pghop check again after the upgrade to compare versions.", n),
			Source: collationDocs})
	}
	docs := "https://www.postgresql.org/docs/current/pgupgrade.html"
	if s.Managed != "" {
		p.Steps = append(p.Steps, Step{Phase: "upgrade", Title: fmt.Sprintf("Upgrade to %s through %s", to.Latest, s.Managed),
			Detail: "Rehearse on a restored snapshot. Check that the provider offers this version and these extension versions; pghop does not know its catalog."})
	} else {
		p.Steps = append(p.Steps,
			Step{Phase: "upgrade", Title: fmt.Sprintf("Install PostgreSQL %s alongside, with the same extensions built for it", to.Latest),
				Detail: join("Do not run CREATE EXTENSION in the new cluster.", preload(preloadOrder(s, r, exts)), "Copy your other settings too."), Objects: packages, Source: docs},
			Step{Phase: "upgrade", Title: "Take a tested backup, then run the checks", Commands: []string{"pg_upgrade --check ..."}, Source: docs},
			Step{Phase: "upgrade", Title: "Stop the old cluster and run pg_upgrade", Commands: []string{"pg_upgrade ..."},
				Detail: "With --link or --swap you cannot simply go back to the old cluster.", Source: docs})
	}
	stats := Step{Phase: "after", Title: "Rebuild planner statistics", Commands: []string{"vacuumdb --all --analyze-in-stages"}, Source: docs}
	if dst >= 18 {
		stats.Commands = []string{"vacuumdb --all --analyze-in-stages --missing-stats-only", "vacuumdb --all --analyze-only"}
	}
	p.Steps = append(p.Steps, stats, Step{Phase: "after", Title: "Update bundled extensions",
		Detail: "Run the update script that pg_upgrade generates, if it reports one.", Source: docs})
	p.Steps = append(append(p.Steps, post...), optional...)
	return p
}

func newest(have string, l rules.Line) string {
	if version.Less(l.Latest, have) {
		return have
	}
	return l.Install()
}

// leaveToExtensions takes objects that belong to an extension out of a list of things to
// repair, and says to update that extension instead. Changing its tables by hand breaks it.
func (p *Plan) leaveToExtensions(s *inspect.Snapshot, r *rules.Set, exts []installed, c rules.MajorChange, objs []string) []string {
	owned := map[string][]string{}
	var names, mine []string
	for _, o := range objs {
		_, name, ok := strings.Cut(o, inspect.PartOf)
		if !ok {
			mine = append(mine, o)
			continue
		}
		if owned[name] == nil {
			names = append(names, name)
		}
		owned[name] = append(owned[name], o)
	}
	if len(names) == 0 {
		return objs
	}
	major := version.Major(s.Version)
	for _, n := range names {
		st := Step{Phase: "blocker", Title: fmt.Sprintf("%s itself is affected: %s", n, c.Title), Objects: owned[n], Source: c.Source,
			Detail: "Do not change its tables yourself. No newer release is known, so ask its maintainers."}
		for _, e := range exts {
			d := r.ForExtension(e.name)
			if e.name != n || d == nil || !slices.ContainsFunc(d.Lines, func(l rules.Line) bool { return l.Supports(major) && version.Less(e.version, l.Latest) }) {
				continue
			}
			st.Phase = "before"
			st.Detail = fmt.Sprintf("Do not change its tables yourself. Update %s as this plan says, then run pghop check again to see that this is gone.", n)
		}
		if st.Phase == "blocker" {
			p.Blockers = append(p.Blockers, st)
		} else {
			p.Steps = append(p.Steps, st)
		}
	}
	return append([]string{}, mine...)
}

// followUps are the repairs left to do once an update has fixed a bug.
func followUps(s *inspect.Snapshot, d *rules.Doc, e installed, exts []installed, phase string) []Step {
	var out []Step
	for _, f := range bugFindings(s, d, e.name, e.real(), exts) {
		if f.server || f.Action == "" || f.Severity == "low" { // over once the update is in
			continue
		}
		out = append(out, Step{Phase: phase, Title: "Then: " + f.Title, Detail: f.Action, Objects: f.Objects, Source: f.Source})
	}
	return out
}

func join(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

func preload(libs []string) string {
	if len(libs) == 0 {
		return ""
	}
	return "Set shared_preload_libraries to the same list (" + strings.Join(libs, ", ") + "); the server does not start if one is missing."
}

func minorHow(s *inspect.Snapshot) string {
	if s.Managed != "" {
		return "Minor release: apply it through " + s.Managed + ". Check that automatic minor upgrades cannot run before the steps above."
	}
	if len(s.Probes["standbys"])+len(s.Probes["patroni"]) > 0 {
		return "Minor release: no dump or pg_upgrade needed. Update and restart the standbys first, then switch over and update the old primary."
	}
	return "Minor release: install the packages and restart. No dump or pg_upgrade needed."
}

// minorSteps are the extra steps of the minor releases between here and the newest one.
func minorSteps(s *inspect.Snapshot, r *rules.Set, exts []installed, level string) []Step {
	var out []Step
	for _, c := range r.Postgres.MinorChanges {
		if c.Level != level {
			continue
		}
		if st, _ := check(r.Postgres, rules.Advisory{Fixed: c.Fixed}, s.Version); st != affected {
			continue
		}
		var objs []string
		if len(c.Settings) > 0 {
			if objs = both(c.Settings, s.Settings); len(objs) == 0 {
				continue
			}
		}
		if c.Probe != "" {
			var hit bool
			if hit, objs = probe(s, c.Probe); !hit {
				continue
			}
		}
		if c.Probe == "third_party" {
			for _, e := range exts {
				if !r.Bundled(e.name) {
					objs = append(objs, e.name)
				}
			}
			for _, l := range s.Preload {
				if !r.Bundled(l) && !slices.Contains(objs, l) {
					objs = append(objs, l)
				}
			}
			if len(objs) == 0 {
				continue
			}
		}
		if !known(c.Probe) {
			c.Action += newerRules
		}
		out = append(out, Step{Phase: "now", Title: c.Title, Detail: c.Action, Objects: objs, Source: c.Source})
	}
	return out
}

func vulnerable(d *rules.Doc, v string) bool {
	return slices.ContainsFunc(d.CVEs, func(a rules.Advisory) bool { st, _ := check(d, a, v); return st == affected })
}

// fixes lists the CVEs that are open in one release and closed in another.
func fixes(d *rules.Doc, from, to string) []string {
	var out []string
	for _, a := range d.CVEs {
		x, _ := check(d, a, from)
		y, _ := check(d, a, to)
		if x == affected && y == notAffected {
			out = append(out, a.ID)
		}
	}
	return out
}

// catalogSteps finds the user's views and functions that name system objects which an
// upgrade removes or reshapes.
func catalogSteps(s *inspect.Snapshot, r *rules.Set, src, dst int) (blockers, before, review []Step) {
	for _, c := range r.Postgres.Catalog {
		if c.Major <= src || c.Major > dst {
			continue
		}
		var gone, body, changed []string
		for _, d := range s.Databases {
			for _, u := range d.Catalog {
				if hit := both(c.Gone, u.Names); len(hit) > 0 {
					o := fmt.Sprintf("%s: %s uses %s", d.Name, u.Name, strings.Join(hit, ", "))
					if u.Kind == "function" {
						body = append(body, o)
					} else {
						gone = append(gone, o)
					}
				}
				if hit := both(c.Changed, u.Names); len(hit) > 0 {
					changed = append(changed, fmt.Sprintf("%s: %s uses %s", d.Name, u.Name, strings.Join(hit, ", ")))
				}
			}
		}
		src := fmt.Sprintf("https://www.postgresql.org/docs/release/%d.0/", c.Major)
		if len(gone) > 0 {
			blockers = append(blockers, Step{Phase: "blocker", Title: fmt.Sprintf("These views use system columns or functions that PostgreSQL %d removed", c.Major),
				Detail: "pg_upgrade --check does not look for this, and the upgrade then fails halfway when it recreates them. Save their definitions, drop them, and create corrected ones afterwards.", Objects: gone, Source: src})
		}
		if len(body) > 0 {
			before = append(before, Step{Phase: "before", Title: fmt.Sprintf("Correct functions that use system columns or functions PostgreSQL %d removed", c.Major),
				Detail: "The upgrade succeeds, but these fail when they are called. Monitoring often depends on them.", Objects: body, Source: src})
		}
		if len(changed) > 0 {
			review = append(review, Step{Phase: "review", Title: fmt.Sprintf("System functions that return different columns from PostgreSQL %d", c.Major),
				Detail: "A view that joins one of these can become ambiguous and stop pg_upgrade. Test on a copy, or drop the views first and create them again afterwards.", Objects: changed, Source: src})
		}
	}
	return blockers, before, review
}

// phase is when an extension change happens.
func phase(shared, sameMajor bool) string {
	switch {
	case sameMajor:
		return "now"
	case shared:
		return "before"
	}
	return "upgrade"
}

// number trims a library version such as "3.9.1-CAPI-1.14.2" to "3.9.1".
func number(v string) string {
	n, _, _ := strings.Cut(v, "-")
	return n
}

// update returns the SQL to change versions. sameMajor is false when the new version only
// exists for the new PostgreSQL major.
func update(d *rules.Doc, l rules.Line, dbs []string, sameMajor bool) []string {
	out := []string{fmt.Sprintf("-- install the %s %s package first, then in: %s", d.Product, l.Install(), strings.Join(dbs, ", "))}
	name := pq.QuoteIdentifier(d.Extension)
	switch {
	case d.Extension == "postgis": // updates the whole PostGIS family in one go
		return append(out, "SELECT postgis_extensions_upgrade();")
	case d.Update == "recreate" || (d.Update == "recreate_major" && !sameMajor):
		return append(out, "DROP EXTENSION "+name+";", "CREATE EXTENSION "+name+";")
	}
	return append(out, fmt.Sprintf("ALTER EXTENSION %s UPDATE TO '%s';", name, l.Latest))
}

func notes(s *inspect.Snapshot, r *rules.Set, exts []installed, now time.Time) []string {
	out := []string{"Versions are compared with upstream releases. Distributions and cloud providers backport fixes, so confirm findings against your vendor's advisories."}
	docs := []*rules.Doc{r.Postgres}
	for _, d := range r.Extensions {
		if has(exts, d.Extension) {
			docs = append(docs, d)
		}
	}
	for _, d := range docs {
		out = append(out, fmt.Sprintf("%s rules are from %s. Coverage: %s", d.Product, d.AsOf, d.Coverage))
		if t, err := time.Parse("2006-01-02", d.AsOf); err == nil && now.Sub(t) > 30*24*time.Hour {
			out = append(out, fmt.Sprintf("WARNING: %s rules are more than 30 days old and may miss new releases and CVEs.", d.Product))
		}
	}
	out = append(out, collationNotes(s)...)
	if s.Standby {
		out = append(out, "WARNING: this is a standby. Scan the primary as well: only it knows the other standbys, slots and Patroni members.")
	}
	if s.Limited {
		out = append(out, "WARNING: this role is not a member of pg_monitor, so standbys, Patroni, backup tools and restricted settings may be missing. Run GRANT pg_monitor TO it for a full check.")
	}
	for _, x := range s.Unchecked {
		out = append(out, "WARNING: this check failed and its result is missing: "+x)
	}
	for _, x := range s.Skipped {
		out = append(out, "WARNING: skipped database "+x)
	}
	for _, d := range s.Databases {
		for _, e := range d.Extensions {
			if e.Available != "" && version.Less(e.Version, e.Available) {
				out = append(out, fmt.Sprintf("%s in %s is at %s but the server has files for %s: ALTER EXTENSION was not run.", e.Name, d.Name, e.Version, e.Available))
			}
		}
	}
	return out
}
