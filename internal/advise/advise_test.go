package advise

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/rules"
)

var now = time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)

func set(t *testing.T) *rules.Set {
	t.Helper()
	st, err := rules.Open("")
	if err != nil {
		t.Fatal(err)
	}
	files, err := st.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s, err := rules.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func snap(v string, probes map[string][]string, exts ...string) *inspect.Snapshot {
	d := inspect.Database{Name: "app", Probes: probes}
	for _, e := range exts {
		n, ver, _ := strings.Cut(e, "@")
		d.Extensions = append(d.Extensions, inspect.Extension{Name: n, Version: ver})
	}
	return &inspect.Snapshot{Version: v, Checksums: true, Databases: []inspect.Database{d}}
}

func analyze(t *testing.T, s *inspect.Snapshot, target int) *Report {
	t.Helper()
	r, err := Analyze(s, set(t), target, now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ids(r *Report) string {
	var o []string
	for _, f := range r.Findings {
		o = append(o, f.ID+f.Kind)
	}
	return strings.Join(o, " ")
}

func titles(ss []Step) string {
	var o []string
	for _, s := range ss {
		o = append(o, s.Phase+": "+s.Title)
	}
	return strings.Join(o, "\n")
}

func want(t *testing.T, got, sub string, present bool) {
	t.Helper()
	if strings.Contains(got, sub) != present {
		t.Errorf("contains %q = %v, want %v, in:\n%s", sub, !present, present, got)
	}
}

func TestCheck(t *testing.T) {
	pg := rules.Advisory{Fixed: []string{"18.6", "16.15"}}
	ext := rules.Advisory{Introduced: "0.6.0", Fixed: []string{"0.8.2"}, Unconfirmed: []string{"0.7"}}
	for _, c := range []struct {
		a     rules.Advisory
		v     string
		parts int
		want  status
	}{
		{pg, "18.5", 1, affected}, {pg, "18.6", 1, notAffected}, {pg, "18.10", 1, notAffected},
		{pg, "17.1", 1, notAffected}, // 17 is not listed, so not affected
		{pg, "19.0", 1, notAffected},
		{ext, "0.5.1", 2, notAffected}, {ext, "0.6.2", 2, affected}, {ext, "0.7.4", 2, unconfirmed},
		{ext, "0.8.1", 2, affected}, {ext, "0.8.2", 2, notAffected}, {ext, "1.0.0", 2, notAffected},
	} {
		if got, _ := check(c.a, c.v, c.parts); got != c.want {
			t.Errorf("check(%s) = %v, want %v", c.v, got, c.want)
		}
	}
}

func TestCurrentServerIsClean(t *testing.T) {
	r := analyze(t, snap("18.7", nil, "vector@1.0.0", "postgis@3.7.1"), 18)
	if len(r.Findings) != 0 || len(r.Plan.Steps) != 0 {
		t.Errorf("want nothing, got %s / %s", ids(r), titles(r.Plan.Steps))
	}
}

func TestNovemberReleaseHas52CVEs(t *testing.T) {
	n := 0
	for _, a := range set(t).Postgres.CVEs {
		for _, f := range a.Fixed {
			if f == "18.7" {
				n++
			}
		}
	}
	if n != 52 { // the count in the official release announcement
		t.Errorf("18.7 fixes %d CVEs in the rules, announcement says 52", n)
	}
}

func TestContribCVEsNeedTheModule(t *testing.T) {
	want(t, ids(analyze(t, snap("16.15", nil), 16)), "CVE-2026-120147", false)
	want(t, ids(analyze(t, snap("16.15", nil, "dblink@1.2"), 16)), "CVE-2026-120147", true)
}

func TestEOLMajorIsNotReportedClean(t *testing.T) {
	r := analyze(t, snap("14.25", nil), 0)
	want(t, ids(r), "eol", true)
	if r.Plan.Target != "18.7" {
		t.Errorf("target = %s, want 18.7", r.Plan.Target)
	}
}

func TestMajorsBeforeTheRulesAreNotReportedClean(t *testing.T) {
	want(t, ids(analyze(t, snap("13.23", nil), 0)), "unknown", true)
}

func TestExtensionIsUpdatedBeforeAndStaysOffBreakingRelease(t *testing.T) {
	r := analyze(t, snap("14.20", nil, "vector@0.7.4", "postgis@3.4.2"), 18)
	got := titles(r.Plan.Steps)
	want(t, got, "before: Update vector 0.7.4 to 0.8.7", true)
	want(t, got, "before: Update postgis 3.4.2 to 3.7.1", true)
	want(t, got, "later: Consider vector 1.0.0", true)
	if strings.Index(got, "Update vector") > strings.Index(got, "run pg_upgrade") {
		t.Error("extension update must come before pg_upgrade")
	}
}

func TestNoSharedReleaseMovesUpdateAfter(t *testing.T) {
	// PostGIS 3.6 stops at 18 and 3.7 starts at 14, so 13 to 19 has no common release.
	r := analyze(t, snap("13.23", nil, "postgis@3.4.7"), 19)
	want(t, titles(r.Plan.Steps), "after: Update postgis 3.4.7 to 3.7.1 on PostgreSQL 19", true)
}

func TestDroppedCompanionExtensionIsRespected(t *testing.T) {
	r := analyze(t, snap("17.12", nil, "postgis@3.5.8", "address_standardizer@3.5.8"), 19)
	want(t, titles(r.Plan.Blockers), "No known postgis release works for PostgreSQL 19", true)
}

func TestBlockers(t *testing.T) {
	probes := map[string][]string{"btree_gist_inet": {"public.net_idx"}}
	s := snap("16.16", probes, "adminpack@2.1", "btree_gist@1.7", "timescaledb@2.20.0")
	r := analyze(t, s, 19)
	got := titles(r.Plan.Blockers)
	want(t, got, "adminpack", true)
	want(t, got, "inet or cidr", true)
	want(t, got, "Confirm timescaledb", true)
	want(t, titles(analyze(t, s, 18).Plan.Blockers), "inet or cidr", false)
}

func TestReindexOnlyWhenIndexesExist(t *testing.T) {
	want(t, ids(analyze(t, snap("17.11", nil), 17)), "PG-2026-11-GIN", false)
	want(t, ids(analyze(t, snap("17.11", map[string][]string{"gin": {"public.i"}}), 17)), "PG-2026-11-GIN", true)
}

func TestChecksumStep(t *testing.T) {
	s := snap("17.12", nil)
	s.Checksums = false
	want(t, titles(analyze(t, s, 18).Plan.Steps), "data checksums", true)
	want(t, titles(analyze(t, snap("17.12", nil), 18).Plan.Steps), "data checksums", false)
}

func TestStaleRulesWarn(t *testing.T) {
	r, err := Analyze(snap("18.7", nil), set(t), 0, now.AddDate(0, 2, 0))
	if err != nil {
		t.Fatal(err)
	}
	want(t, strings.Join(r.Notes, "\n"), "more than 30 days old", true)
}

func withExt(s *inspect.Snapshot, name string, edit func(*inspect.Extension)) *inspect.Snapshot {
	for i := range s.Databases[0].Extensions {
		if e := &s.Databases[0].Extensions[i]; e.Name == name {
			edit(e)
		}
	}
	return s
}

func details(ss []Step) string {
	var o []string
	for _, s := range ss {
		o = append(o, s.Title+" | "+s.Detail)
	}
	return strings.Join(o, "\n")
}

func geos(v string) func(*inspect.Extension) {
	return func(e *inspect.Extension) { e.Libs = map[string]string{"geos": v} }
}

func TestDependencyOrder(t *testing.T) {
	got := dependencyOrder([]installed{{name: "a", requires: []string{"z"}}, {name: "m", requires: []string{"a"}}, {name: "z"}})
	if got[0].name != "z" || got[1].name != "a" || got[2].name != "m" {
		t.Errorf("got %v", got)
	}
	// A cycle must not hang or lose anything.
	if n := len(dependencyOrder([]installed{{name: "a", requires: []string{"b"}}, {name: "b", requires: []string{"a"}}})); n != 2 {
		t.Errorf("cycle: got %d extensions", n)
	}
}

func TestDependentsAreNamedButFamilyIsNot(t *testing.T) {
	s := snap("16.16", nil, "postgis@3.4.2", "postgis_raster@3.4.2", "pgrouting@3.6.0")
	withExt(s, "postgis_raster", func(e *inspect.Extension) { e.Requires = []string{"postgis"} })
	withExt(s, "pgrouting", func(e *inspect.Extension) { e.Requires = []string{"postgis"} })
	got := details(analyze(t, s, 18).Plan.Steps)
	want(t, got, "check they support 3.7.1: pgrouting.", true)
}

func TestOldGEOSPicksAReleaseThatRunsOnIt(t *testing.T) {
	s := withExt(snap("16.16", nil, "postgis@3.4.2"), "postgis", geos("3.9.1-CAPI-1.14.2"))
	got := details(analyze(t, s, 18).Plan.Steps)
	want(t, got, "Update postgis 3.4.2 to 3.6.5", true)
	want(t, got, "Upgrade GEOS", false)
	want(t, got, "Needs GEOS 3.10 or newer; this server has 3.9.1.", true)
}

func TestOldGEOSBecomesAStepWhenUnavoidable(t *testing.T) {
	// Only PostGIS 3.7 runs on 19, and it needs GEOS 3.10.
	s := withExt(snap("16.16", nil, "postgis@3.4.2"), "postgis", geos("3.9.1-CAPI-1.14.2"))
	got := titles(analyze(t, s, 19).Plan.Steps)
	want(t, got, "before: Upgrade GEOS from 3.9.1 to 3.10 or newer\nbefore: Update postgis 3.4.2 to 3.7.1", true)
}

func TestGEOS310IsNewerThan39(t *testing.T) {
	s := withExt(snap("16.16", nil, "postgis@3.4.2"), "postgis", geos("3.12.1-CAPI-1.18.1"))
	want(t, details(analyze(t, s, 18).Plan.Steps), "to 3.7.1", true)
}

func TestUnknownGEOSIsSaid(t *testing.T) {
	want(t, details(analyze(t, snap("16.16", nil, "postgis@3.4.2"), 18).Plan.Steps), "Needs GEOS 3.10 or newer, which pghop could not read", true)
}

func TestMissingRequirement(t *testing.T) {
	s := withExt(snap("16.16", nil, "foo@1.0"), "foo", func(e *inspect.Extension) {
		e.Available, e.AvailableRequires = "2.0", []string{"bar"}
	})
	want(t, ids(analyze(t, s, 16)), "dependency", true)
}

func withColl(s *inspect.Snapshot, c ...inspect.Collation) *inspect.Snapshot {
	s.Databases[0].Collations = c
	return s
}

func TestChangedCollation(t *testing.T) {
	c := inspect.Collation{Name: "database default", Default: true, Recorded: "2.31", Actual: "2.39", Indexes: []string{"public.users_email_key"}}
	r := analyze(t, withColl(snap("16.4", nil), c), 16)
	want(t, ids(r), "collation", true)
	got := titles(r.Plan.Steps)
	if strings.Index(got, "Rebuild text indexes") < strings.Index(got, "Update PostgreSQL 16.4") {
		t.Errorf("rebuild must follow the minor update:\n%s", got)
	}
	for _, st := range r.Plan.Steps {
		if strings.Contains(st.Title, "Rebuild text") {
			if last := st.Commands[len(st.Commands)-1]; last != `ALTER DATABASE "app" REFRESH COLLATION VERSION;` {
				t.Errorf("refresh must come last, got %s", last)
			}
		}
	}
}

func TestMatchingCollationOnlyMattersForMajorUpgrades(t *testing.T) {
	c := inspect.Collation{Name: "database default", Default: true, Recorded: "2.39", Actual: "2.39", Indexes: []string{"public.i"}}
	r := analyze(t, withColl(snap("16.16", nil), c), 16)
	want(t, ids(r), "collation", false)
	want(t, titles(r.Plan.Steps), "glibc", false)
	want(t, titles(analyze(t, withColl(snap("16.16", nil), c), 18).Plan.Steps), "before: Keep the same glibc", true)
}

func TestUnrecordedCollationIsNotReportedFine(t *testing.T) {
	c := inspect.Collation{Name: "database default", Default: true, Indexes: []string{"public.i"}}
	want(t, strings.Join(analyze(t, withColl(snap("14.25", nil), c), 18).Notes, " "), "no text sorting version to compare for app", true)
}
