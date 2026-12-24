package advise

import (
	"fmt"
	"slices"
	"strings"

	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/rules"
	"github.com/amgraber/pghop/version"
)

// Together shows which releases of all installed extensions work side by side, for the
// running PostgreSQL major and every later one.
type Together struct {
	Highest int       `json:"highest"` // newest major that every extension with rules can reach
	Rows    []FitRow  `json:"extensions"`
	Holding []Holding `json:"holding_back,omitempty"`
	Unknown []string  `json:"unknown,omitempty"` // no rules, so nothing is promised about them
	Bundled int       `json:"bundled"`           // extensions that ship with PostgreSQL and move with it
	// Preload is an order for shared_preload_libraries that suits every extension.
	Preload []string `json:"preload,omitempty"`
	// Tested is the real upgrade in pghop's CI that covered all these extensions at once.
	Tested *rules.Tested `json:"tested,omitempty"`
}

// FitRow is one extension with the release to be on for each PostgreSQL major.
type FitRow struct {
	Name      string `json:"name"`
	Installed string `json:"installed,omitempty"`
	Fits      []Fit  `json:"fits"`
}

// Fit is one cell. Without a Release the extension cannot get to that major.
type Fit struct {
	Postgres int    `json:"postgres"`
	Release  string `json:"release,omitempty"`
	During   bool   `json:"during,omitempty"` // no release runs on both sides, so it changes during the upgrade
	Via      int    `json:"via,omitempty"`    // needs a stop at this major first
}

// Holding names what keeps the cluster from a PostgreSQL major.
type Holding struct {
	Postgres  int    `json:"postgres"`
	Extension string `json:"extension"`
	Reason    string `json:"reason"`
}

// together fills the table. It uses the same choices as the plan, so they cannot disagree.
func together(s *inspect.Snapshot, r *rules.Set, exts []installed, target int) *Together {
	t := &Together{Preload: preloadOrder(s, r, exts)}
	src := version.Major(s.Version)
	rows := map[string]*FitRow{}
	var order []string
	for _, e := range exts {
		switch d := r.ForExtension(e.name); {
		case d == nil && r.Bundled(e.name):
			t.Bundled++
		case d == nil:
			if !slices.Contains(t.Unknown, e.name) {
				t.Unknown = append(t.Unknown, e.name)
			}
		case d.Extension == e.name:
			k := e.name + " " + e.version
			if rows[k] == nil {
				rows[k] = &FitRow{Name: e.name, Installed: e.version}
				if e.pkg != "" {
					rows[k].Installed = e.pkg
				}
				order = append(order, k)
			}
		}
	}
	if len(order) == 0 {
		return t
	}
	for i := len(r.Postgres.Lines) - 1; i >= 0; i-- {
		dst := version.Major(r.Postgres.Lines[i].Line)
		if dst < src {
			continue
		}
		ok := true
		mid, after, all := way(s, r, exts, src, dst)
		for j, e := range exts {
			row := rows[e.name+" "+e.version]
			d := r.ForExtension(e.name)
			if row == nil || d == nil || d.Extension != e.name {
				continue
			}
			f := Fit{Postgres: dst, Via: mid}
			l, shared, found := pick(s, d, e, exts, line(r, src), src, dst)
			switch {
			case found && !shared && d.Bridge && !all:
				t.Holding = append(t.Holding, Holding{dst, e.name, fmt.Sprintf("no release runs on both PostgreSQL %d and %d, and it needs the same one on both sides", src, dst)})
			case !found:
				t.Holding = append(t.Holding, Holding{dst, e.name, whyNone(d, exts, dst)})
			default:
				f.Release = release(d, after[j].version)
				if dst == src {
					f.Release = newest(e.version, bestNow(d, l, exts, src))
				}
				f.During = !shared && mid == 0
			}
			ok = ok && f.Release != ""
			row.Fits = append(row.Fits, f)
		}
		if ok {
			t.Highest = dst
		}
	}
	for _, k := range order {
		t.Rows = append(t.Rows, *rows[k])
	}
	if len(t.Unknown) == 0 {
		t.Tested = rules.TestedWith(src, target, t.names())
	}
	return t
}

// bestNow goes one line further than l when that fixes CVEs, as the plan does.
func bestNow(d *rules.Doc, l rules.Line, exts []installed, major int) rules.Line {
	for _, n := range d.Lines {
		if n.Supports(major) && version.Less(l.Latest, n.Latest) {
			if drops(n, exts) == "" && len(fixes(d, l.Latest, n.Latest)) > 0 {
				return n
			}
			break
		}
	}
	return l
}

// whyNone says why no release of an extension can be used on a major.
func whyNone(d *rules.Doc, exts []installed, major int) string {
	newestMajor := 0
	for _, l := range d.Lines {
		if l.Supports(major) {
			if x := drops(l, exts); x != "" {
				return fmt.Sprintf("the releases for it no longer include %s, which you use", x)
			}
			return "only releases older than yours run on it"
		}
		newestMajor = max(newestMajor, l.PG[1])
	}
	if newestMajor < major {
		return "no known release supports it yet"
	}
	return "no known release supports it"
}

// release turns the version PostgreSQL shows into the one to install.
func release(d *rules.Doc, v string) string {
	for _, l := range d.Lines {
		if l.Latest == v {
			return l.Install()
		}
	}
	return v
}

// position is where a library stands in the preload list, or -1.
func position(list []string, lib string) int {
	return slices.IndexFunc(list, func(x string) bool { return strings.TrimPrefix(x, "$libdir/") == lib })
}

// preloadFindings reports extensions that are loaded in an order they do not support.
func preloadFindings(s *inspect.Snapshot, r *rules.Set, exts []installed) []Finding {
	var out []Finding
	seen := map[string]bool{} // databases can have different versions, but there is one order
	for _, e := range exts {
		d := r.ForExtension(e.name)
		if d == nil || d.Extension != e.name || d.Preload == nil || seen[e.name] {
			continue
		}
		seen[e.name] = true
		me := position(s.Preload, d.Preload.Library)
		for _, b := range d.Preload.Before {
			if at := position(s.Preload, b); me >= 0 && at >= 0 && at < me {
				out = append(out, Finding{Kind: "order", ID: "ORDER-" + d.Preload.Library + "-" + b, Product: e.name, Severity: "medium", Installed: e.version,
					Title:  fmt.Sprintf("%s is loaded after %s", d.Preload.Library, b),
					Action: d.Preload.Why + " Restart PostgreSQL after changing shared_preload_libraries to: " + strings.Join(preloadOrder(s, r, exts), ", "),
					Source: d.Preload.Source})
			}
		}
	}
	return out
}

// preloadOrder arranges the libraries that are loaded now, or would have to be, so that
// every known rule is met. Anything without a rule keeps its place.
func preloadOrder(s *inspect.Snapshot, r *rules.Set, exts []installed) []string {
	out := slices.Clone(s.Preload)
	var docs []*rules.Doc
	for _, e := range exts {
		d := r.ForExtension(e.name)
		if d == nil || d.Extension != e.name || d.Preload == nil || slices.Contains(docs, d) {
			continue
		}
		docs = append(docs, d)
		if s.Offline && position(out, d.Preload.Library) < 0 {
			out = append(out, d.Preload.Library)
		}
	}
	move := func(from, to int) {
		if from > to && to >= 0 {
			x := out[from]
			out = slices.Insert(slices.Delete(out, from, from+1), to, x)
		}
	}
	for _, d := range docs {
		for _, b := range d.Preload.Before {
			move(position(out, d.Preload.Library), position(out, b))
		}
	}
	for _, d := range docs {
		if d.Preload.First {
			move(position(out, d.Preload.Library), 0)
		}
	}
	return out
}

// crossings are the steps a rule attaches to passing a version of an extension.
func crossings(s *inspect.Snapshot, d *rules.Doc, from, to, level, phase string) []Step {
	var out []Step
	for _, c := range d.MinorChanges {
		if c.Level != level || (c.Introduced != "" && version.Less(from, c.Introduced)) ||
			!slices.ContainsFunc(c.Fixed, func(f string) bool { return version.Less(from, f) && !version.Less(to, f) }) {
			continue
		}
		var objs []string
		if c.Probe != "" {
			var hit bool
			if hit, objs = probe(s, c.Probe); !hit {
				continue
			}
		}
		if !known(c.Probe) {
			c.Action += newerRules
		}
		out = append(out, Step{Phase: phase, Title: c.Title, Detail: c.Action, Objects: objs, Source: c.Source})
	}
	return out
}

// Combine answers for extensions that are only named, without a database: which releases
// work together. Names may carry the installed version: postgis@3.4.2.
func Combine(r *rules.Set, major int, names []string) (*Together, []Finding, error) {
	l, ok := findLine(r.Postgres, fmt.Sprint(major))
	if !ok {
		return nil, nil, fmt.Errorf("the rules have no data for PostgreSQL %d", major)
	}
	db := inspect.Database{Name: "yours"}
	for _, x := range names {
		n, v, versioned := strings.Cut(strings.ToLower(x), "@")
		if n == "pgvector" { // the project's name, which people use more than the extension's
			n = "vector"
		}
		if n == "" || versioned && len(version.Parse(v)) == 0 {
			return nil, nil, fmt.Errorf("cannot read %q; write name or name@version, such as postgis@3.4.2", x)
		}
		if slices.ContainsFunc(db.Extensions, func(e inspect.Extension) bool { return e.Name == n }) {
			return nil, nil, fmt.Errorf("%s is listed twice", n)
		}
		e := inspect.Extension{Name: n, Version: v}
		if d := r.ForExtension(n); d != nil && d.Extension == n {
			for need := range d.Lines[0].Needs {
				e.Requires = append(e.Requires, need)
			}
			for _, l := range d.Lines { // people name the package, and rules go by the SQL version
				if l.Package != "" && v != "" && v != l.Latest && d.LineOf(v) == l.Line {
					e.Version, e.Package = l.Latest, v
				}
			}
		}
		db.Extensions = append(db.Extensions, e)
	}
	s := &inspect.Snapshot{Version: l.Latest, Offline: true, Databases: []inspect.Database{db}}
	exts := inOrder(s, r)
	t := together(s, r, exts, 0)
	var out []Finding
	for _, e := range exts {
		for _, need := range e.requires {
			if !has(exts, need) {
				out = append(out, Finding{Kind: "dependency", Product: e.name, Severity: "medium", Title: "It needs " + need + ", which is not in your list"})
			}
		}
		if e.version != "" {
			for _, f := range extensionFindings(s, r, []installed{e}, exts) {
				if f.Kind != "update" && f.Kind != "unknown" {
					out = append(out, f)
				}
			}
		}
	}
	order(out)
	return t, out, nil
}

func (t *Together) names() []string {
	out := make([]string, 0, len(t.Rows))
	for _, x := range t.Rows {
		out = append(out, x.Name)
	}
	return out
}
