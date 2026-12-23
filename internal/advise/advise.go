// Package advise turns a snapshot and rules into findings and an upgrade plan.
package advise

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/internal/rules"
	"github.com/amgraber/pghop/internal/version"
)

// Finding is one thing the user should know about the running cluster.
type Finding struct {
	Kind      string   `json:"kind"` // cve, bug, update, eol or unknown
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
}

// Report is the full result.
type Report struct {
	Server   string    `json:"server"`
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
	Plan     Plan      `json:"plan"`
	Notes    []string  `json:"notes,omitempty"`
}

type installed struct {
	name, version string
	dbs           []string
}

// Analyze builds the report. target is a PostgreSQL major, or 0 to choose one.
func Analyze(s *inspect.Snapshot, r *rules.Set, target int, now time.Time) (*Report, error) {
	major := version.Major(s.Version)
	line, ok := findLine(r.Postgres, strconv.Itoa(major))
	if !ok {
		return nil, fmt.Errorf("the rules have no data for PostgreSQL %d; update the rules", major)
	}
	exts := collect(s)
	rep := &Report{Server: s.FullVersion, Version: s.Version}
	rep.Findings = append(serverFindings(s, r, line, exts, now), extensionFindings(s, r, exts)...)
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if Rank(a.Severity) != Rank(b.Severity) {
			return Rank(a.Severity) > Rank(b.Severity)
		}
		return a.CVSS > b.CVSS
	})
	if target == 0 {
		target = defaultTarget(r, exts, major)
	}
	if target < major {
		return nil, fmt.Errorf("target %d is older than the running major %d", target, major)
	}
	tline, ok := findLine(r.Postgres, strconv.Itoa(target))
	if !ok {
		return nil, fmt.Errorf("the rules have no data for PostgreSQL %d", target)
	}
	rep.Plan = plan(s, r, exts, line, tline)
	rep.Notes = notes(s, r, exts, now)
	return rep, nil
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
)

// check decides whether v is affected. parts is how many version parts make a release line.
func check(a rules.Advisory, v string, parts int) (status, string) {
	if a.Introduced != "" && version.Less(v, a.Introduced) {
		return notAffected, ""
	}
	line := version.Line(v, parts)
	for _, u := range a.Unconfirmed {
		if u == line {
			return unconfirmed, ""
		}
	}
	lowest := a.Fixed[0]
	for _, f := range a.Fixed {
		if version.Line(f, parts) == line {
			if version.Less(v, f) {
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
	if parts > 1 && version.Less(v, lowest) {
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
				out = append(out, installed{name: e.Name, version: e.Version})
			}
			out[i].dbs = append(out[i].dbs, d.Name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name+out[i].version < out[j].name+out[j].version })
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

// probe returns whether a named check hits, and the objects it found as db: index.
func probe(s *inspect.Snapshot, name string) (bool, []string) {
	if name == "checksums_off" {
		return !s.Checksums, nil
	}
	var out []string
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
	covered := false
	for _, a := range pg.CVEs {
		for _, f := range a.Fixed {
			covered = covered || version.Major(f) <= version.Major(s.Version)
		}
		if a.Module != "" && !has(exts, a.Module) {
			continue
		}
		if st, fixed := check(a, s.Version, 1); st == affected {
			src := a.Source
			if src == "" {
				src = "https://www.postgresql.org/support/security/" + a.ID + "/"
			}
			out = append(out, Finding{Kind: "cve", ID: a.ID, Product: "PostgreSQL", Severity: severity(a), CVSS: a.CVSS,
				Component: a.Component, Title: a.Title, Installed: s.Version, FixedIn: fixed, Source: src})
		}
	}
	if !covered {
		out = append(out, Finding{Kind: "unknown", Product: "PostgreSQL", Severity: "unrated", Installed: s.Version,
			Title:  fmt.Sprintf("CVEs are not evaluated for PostgreSQL %s, which is too old for the rules", line.Line),
			Action: "Treat it as vulnerable.", Source: pg.CVEsSource})
	}
	return append(out, bugFindings(s, pg, "PostgreSQL", s.Version, 1)...)
}

func bugFindings(s *inspect.Snapshot, d *rules.Doc, product, v string, parts int) []Finding {
	var out []Finding
	for _, b := range d.Bugs {
		st, fixed := check(b, v, parts)
		if st != affected {
			continue
		}
		var objs []string
		if b.Probe != "" {
			var hit bool
			if hit, objs = probe(s, b.Probe); !hit {
				continue
			}
		}
		out = append(out, Finding{Kind: "bug", ID: b.ID, Product: product, Severity: severity(b), Title: b.Title,
			Installed: v, FixedIn: fixed, Action: b.Action, Objects: objs, Source: b.Source})
	}
	return out
}

func extensionFindings(s *inspect.Snapshot, r *rules.Set, exts []installed) []Finding {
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
			switch st, fixed := check(a, e.version, 2); st {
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
		out = append(out, bugFindings(s, d, e.name, e.version, 2)...)
		for _, l := range d.Lines {
			if l.Supports(major) && version.Less(e.version, l.Latest) {
				out = append(out, Finding{Kind: "update", Product: e.name, Severity: "low", Installed: e.version, FixedIn: l.Latest,
					Title: "A newer release is available for this PostgreSQL version", Source: d.LinesSource})
				break
			}
		}
	}
	return out
}

// defaultTarget is the newest major that has had at least one minor release and that
// every extension with rules supports.
func defaultTarget(r *rules.Set, exts []installed, major int) int {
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
				if _, _, found := pick(d, e, exts, major, m); !found {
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

// pick chooses the extension release to be on when crossing from one major to another.
// shared is true when that release runs on both, which avoids changing two things at once.
func pick(d *rules.Doc, e installed, exts []installed, from, to int) (l rules.Line, shared, found bool) {
	score := func(l rules.Line) int {
		n := 0
		if l.Supports(from) {
			n += 8
		}
		if l.Line == version.Line(e.version, 2) {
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

	if version.Less(s.Version, from.Latest) {
		p.Steps = append(p.Steps, Step{Phase: "now", Title: fmt.Sprintf("Update PostgreSQL %s to %s", s.Version, from.Latest),
			Detail: "Minor release: install the packages and restart. No dump or pg_upgrade needed.", Source: r.Postgres.LinesSource})
		for _, f := range bugFindings(s, r.Postgres, "PostgreSQL", s.Version, 1) {
			p.Steps = append(p.Steps, Step{Phase: "now", Title: "Then: " + f.Title, Detail: f.Action, Objects: f.Objects, Source: f.Source})
		}
	}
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
		l, shared, ok := pick(d, e, exts, src, dst)
		if !ok {
			p.Blockers = append(p.Blockers, Step{Phase: "blocker", Title: fmt.Sprintf("No known %s release works for PostgreSQL %d here", e.name, dst),
				Source: d.LinesSource})
			continue
		}
		if version.Less(e.version, l.Latest) {
			st := Step{Phase: "before", Title: fmt.Sprintf("Update %s %s to %s", e.name, e.version, l.Latest), Detail: l.Notes,
				Commands: update(d, l, e.dbs), Source: d.LinesSource}
			if !shared {
				st.Phase = "after"
				st.Title += fmt.Sprintf(" on PostgreSQL %d", dst)
				st.Detail = strings.TrimSpace(fmt.Sprintf("No release covers both PostgreSQL %d and %d, so the version changes during the major upgrade. Rehearse this on a copy. %s", src, dst, l.Notes))
				post = append(post, st)
			} else {
				if dst == src {
					st.Phase = "now"
				}
				p.Steps = append(p.Steps, st)
			}
			for _, f := range bugFindings(s, d, e.name, e.version, 2) {
				p.Steps = append(p.Steps, Step{Phase: st.Phase, Title: "Then: " + f.Title, Detail: f.Action, Objects: f.Objects, Source: f.Source})
			}
		}
		for _, n := range d.Lines {
			if !n.Supports(dst) || !version.Less(l.Latest, n.Latest) {
				continue
			}
			detail := n.Notes
			if x := drops(n, exts); x != "" {
				detail += fmt.Sprintf(" You use %s, so sort that out first.", x)
			}
			optional = append(optional, Step{Phase: "later", Title: fmt.Sprintf("Consider %s %s, separately from this upgrade", e.name, n.Latest),
				Detail: strings.TrimSpace(detail), Source: d.LinesSource})
			break
		}
	}
	if dst == src {
		p.Steps = append(p.Steps, optional...)
		return p
	}

	for _, c := range r.Postgres.MajorChanges {
		if c.Major <= src || c.Major > dst {
			continue
		}
		if c.Extension != "" && !has(exts, c.Extension) {
			continue
		}
		var objs []string
		if c.Probe != "" {
			var hit bool
			if hit, objs = probe(s, c.Probe); !hit {
				continue
			}
		}
		st := Step{Phase: c.Level, Title: c.Title, Detail: c.Action, Objects: objs, Source: c.Source}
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

	docs := "https://www.postgresql.org/docs/current/pgupgrade.html"
	if s.Managed != "" {
		p.Steps = append(p.Steps, Step{Phase: "upgrade", Title: fmt.Sprintf("Upgrade to %s through %s", to.Latest, s.Managed),
			Detail: "Rehearse on a restored snapshot. Check that the provider offers this version and these extension versions; pghop does not know its catalog."})
	} else {
		p.Steps = append(p.Steps,
			Step{Phase: "upgrade", Title: fmt.Sprintf("Install PostgreSQL %s alongside, with the same extensions built for %d", to.Latest, dst),
				Detail: "Do not run CREATE EXTENSION in the new cluster. Copy over shared_preload_libraries and other settings.", Source: docs},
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

func update(d *rules.Doc, l rules.Line, dbs []string) []string {
	out := []string{fmt.Sprintf("-- install the %s %s package first, then in: %s", d.Product, l.Latest, strings.Join(dbs, ", "))}
	return append(out, strings.ReplaceAll(d.UpdateSQL, "{version}", l.Latest))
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
