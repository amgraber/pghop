package advise

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/internal/rules"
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
	want(t, ids(r), "unknown", true)
	if r.Plan.Target != "18.7" {
		t.Errorf("target = %s, want 18.7", r.Plan.Target)
	}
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
