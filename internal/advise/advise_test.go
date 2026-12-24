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
	p := &rules.Doc{}
	x := &rules.Doc{Extension: "x"}
	for _, c := range []struct {
		a    rules.Advisory
		v    string
		d    *rules.Doc
		want status
	}{
		{pg, "18.5", p, affected}, {pg, "18.6", p, notAffected}, {pg, "18.10", p, notAffected},
		{pg, "17.1", p, notAffected}, // 17 is not listed, so not affected
		{pg, "19.0", p, notAffected},
		{ext, "0.5.1", x, notAffected}, {ext, "0.6.2", x, affected}, {ext, "0.7.4", x, unconfirmed},
		{ext, "0.8.1", x, affected}, {ext, "0.8.2", x, notAffected}, {ext, "1.0.0", x, notAffected},
	} {
		if got, _ := check(c.d, c.a, c.v); got != c.want {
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
	s := snap("16.16", probes, "adminpack@2.1", "btree_gist@1.7", "pg_search@0.20.0")
	r := analyze(t, s, 19)
	got := titles(r.Plan.Blockers)
	want(t, got, "adminpack", true)
	want(t, got, "inet or cidr", true)
	want(t, got, "Confirm pg_search", true)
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

// --- failures people reported, replayed

// Order of two step titles in a plan.
func ordered(t *testing.T, plan, first, second string) {
	t.Helper()
	a, b := strings.Index(plan, first), strings.Index(plan, second)
	if a < 0 || b < 0 || a > b {
		t.Errorf("want %q before %q in:\n%s", first, second, plan)
	}
}

// PostgreSQL 16.16 and its siblings stop every TimescaleDB job, unless TimescaleDB goes first.
func TestExtensionThatBreaksOnTheNewMinorGoesFirst(t *testing.T) {
	got := titles(analyze(t, snap("16.15", nil, "timescaledb@2.27.2"), 16).Plan.Steps)
	ordered(t, got, "Update timescaledb 2.27.2 to 2.32.3 before PostgreSQL itself", "Update PostgreSQL 16.15 to 16.16")
	if strings.Count(got, "Update timescaledb") != 1 {
		t.Errorf("one TimescaleDB update is enough:\n%s", got)
	}
	// Its own line never got a fix, so the plan has to leave the line.
	got = titles(analyze(t, snap("16.15", nil, "timescaledb@2.25.2"), 16).Plan.Steps)
	want(t, got, "Update timescaledb 2.25.2 to 2.26.4", false)
	ordered(t, got, "before PostgreSQL itself", "Update PostgreSQL 16.15 to 16.16")
	// Already there: that is a fault now, not a step for later.
	want(t, ids(analyze(t, snap("16.16", nil, "timescaledb@2.27.2"), 16)), "TS-11015bug", true)
	want(t, ids(analyze(t, snap("16.15", nil, "timescaledb@2.27.2"), 16)), "TS-11015bug", false)
}

func TestPartmanWorkerOnlyMattersWhenPreloaded(t *testing.T) {
	want(t, ids(analyze(t, snap("18.7", nil, "pg_partman@5.5.0"), 18)), "PARTMAN-891", false)
	s := snap("18.7", nil, "pg_partman@5.5.0")
	s.Probes = map[string][]string{"pg_partman_bgw": {"pg_partman_bgw is preloaded"}}
	want(t, ids(analyze(t, s, 18)), "PARTMAN-891", true)
}

// TimescaleDB must be the same version on both sides, and none runs on both 14 and 18.
func TestTwoStepUpgradeWhenNoReleaseBridges(t *testing.T) {
	r := analyze(t, snap("14.20", map[string][]string{"text_index": {"public.i"}}, "timescaledb@2.17.2", "vector@0.7.4"), 18)
	if len(r.Plan.Blockers) > 0 || r.Plan.Target != "17.12" || r.Plan.Then == nil || r.Plan.Then.Target != "18.7" || r.Plan.Then.Then != nil {
		t.Fatalf("got %+v", r.Plan)
	}
	second := titles(r.Plan.Then.Steps)
	want(t, second, "Update PostgreSQL 14", false)
	want(t, second, "Update timescaledb", false) // the first upgrade ends on one that works for both
	want(t, titles(r.Plan.Steps), "after: Then update timescaledb to 2.32.3 right away", true)
	want(t, second, "Update vector", false) // done in the first upgrade
	if r := analyze(t, snap("15.20", nil, "timescaledb@2.28.5"), 18); r.Plan.Then != nil || len(r.Plan.Blockers) > 0 {
		t.Errorf("15 to 18 is direct, got %+v", r.Plan)
	}
}

// pgaudit has no update path between majors, and pg_repack has none at all.
func TestExtensionsWithoutAnUpdatePathAreRecreated(t *testing.T) {
	cmds := func(ss []Step) string {
		var o []string
		for _, s := range ss {
			o = append(o, s.Phase+" "+strings.Join(s.Commands, " "))
		}
		return strings.Join(o, "\n")
	}
	got := cmds(analyze(t, snap("16.16", nil, "pgaudit@16.1", "pg_repack@1.5.0"), 18).Plan.Steps)
	want(t, got, `DROP EXTENSION "pg_repack"; CREATE EXTENSION "pg_repack";`, true)
	want(t, got, `after -- install the pgaudit 18.1 package first, then in: app DROP EXTENSION "pgaudit"; CREATE EXTENSION "pgaudit";`, true)
	got = cmds(analyze(t, snap("16.16", nil, "pgaudit@16.1"), 16).Plan.Steps)
	want(t, got, `ALTER EXTENSION "pgaudit" UPDATE TO '16.2';`, true)
}

func TestPgauditLines(t *testing.T) {
	for v, lost := range map[string]bool{"16.1": true, "16.2": false, "1.7.1": true, "1.7.2": false, "18.0": true, "19.0": false} {
		pg := map[string]string{"16": "16.16", "1.": "15.20", "18": "18.7", "19": "19.0"}[v[:2]]
		want(t, ids(analyze(t, snap(pg, nil, "pgaudit@"+v), 0)), "PGAUDIT-LOST-DDL", lost)
	}
}

// Aurora 15 to 16 and self-hosted 16 to 17 upgrades failed on monitoring views like these.
func TestViewsOnRemovedSystemColumns(t *testing.T) {
	s := snap("16.16", nil)
	s.Databases[0].Catalog = []inspect.CatalogUse{
		{Kind: "view", Name: "mon.ckpt", Names: []string{"pg_stat_bgwriter", "pg_stat_bgwriter.checkpoints_timed"}},
		{Kind: "view", Name: "mon.fine", Names: []string{"pg_stat_bgwriter", "pg_stat_bgwriter.buffers_clean"}},
		{Kind: "function", Name: "mon.f()", Names: []string{"pg_stat_wal", "pg_stat_wal.wal_sync"}},
	}
	r := analyze(t, s, 18)
	want(t, titles(r.Plan.Blockers), "PostgreSQL 17 removed", true)
	if o := r.Plan.Blockers[0].Objects; len(o) != 1 || o[0] != "app: mon.ckpt uses pg_stat_bgwriter.checkpoints_timed" {
		t.Errorf("got %v", o)
	}
	want(t, titles(r.Plan.Steps), "before: Correct functions that use system columns or functions PostgreSQL 18 removed", true)
	want(t, titles(analyze(t, s, 16).Plan.Blockers), "removed", false)
}

func TestNovemberMinorNeedsRebuiltExtensions(t *testing.T) {
	r := analyze(t, snap("17.11", nil, "vector@0.8.7", "pg_trgm@1.6"), 17)
	ordered(t, titles(r.Plan.Steps), "Get extension packages rebuilt", "Update PostgreSQL 17.11")
	if o := r.Plan.Steps[0].Objects; len(o) != 1 || o[0] != "vector" {
		t.Errorf("only extensions from outside need it, got %v", o)
	}
	want(t, titles(analyze(t, snap("17.11", nil, "pg_trgm@1.6"), 17).Plan.Steps), "Get extension packages rebuilt", false)
	want(t, titles(analyze(t, snap("17.12", nil, "vector@0.8.7"), 17).Plan.Steps), "Get extension packages rebuilt", false)
}

// The August 2026 minor releases refuse wal2json and other plugins until they are listed.
func TestOutputPluginsAreAllowedBeforeTheMinorUpdate(t *testing.T) {
	s := snap("16.14", nil)
	s.Probes = map[string][]string{"custom_output_plugins": {"cdc (wal2json)"}}
	ordered(t, titles(analyze(t, s, 16).Plan.Steps), "Allow your replication plugins", "Update PostgreSQL 16.14")
	s.Version = "16.16"
	want(t, titles(analyze(t, s, 16).Plan.Steps), "Allow your replication plugins", false)
	want(t, titles(analyze(t, s, 18).Plan.Steps), "Allow the replication plugins on the new cluster", true)
	want(t, ids(analyze(t, s, 16)), "PG-2026-08-PLUGINS", false)
	s.Probes["refused_output_plugins"] = []string{"cdc (wal2json)"}
	want(t, ids(analyze(t, s, 16)), "PG-2026-08-PLUGINSbug", true)
}

func TestReplicationSetups(t *testing.T) {
	s := snap("16.16", nil, "citus@13.6-1")
	s.Probes = map[string][]string{"patroni": {"Patroni heartbeat"}, "subscriptions": {"sub in app"}, "origins": {"spk_x"}, "pgbackrest": {"x"},
		"physical_slots": {"node2"}, "wal_archiving": {"x"}, "install_user": {"admin"}, "slots_lost": {"s"}}
	r := analyze(t, s, 17)
	got := titles(r.Plan.Steps)
	for _, w := range []string{"before: Patroni:", "before: Subscriptions lose their position", "before: Replication positions kept by other tools", "before: Citus: save",
		"after: Citus: restore", "after: pgBackRest: run stanza-upgrade", "after: Create physical replication slots again", "after: Take a full backup", "same first superuser"} {
		want(t, got, w, true)
	}
	want(t, titles(r.Plan.Blockers), "lost WAL", false) // pg_upgrade ignores slots before 17
	s.Version = "17.12"
	want(t, titles(analyze(t, s, 18).Plan.Blockers), "lost WAL", true)
}

func TestLimitedScansSaySo(t *testing.T) {
	s := snap("18.7", nil)
	s.Standby, s.Limited, s.Unchecked = true, true, []string{"app: collations: denied"}
	got := strings.Join(analyze(t, s, 18).Notes, "\n")
	for _, w := range []string{"this is a standby", "GRANT pg_monitor", "result is missing: app: collations: denied"} {
		want(t, got, w, true)
	}
}

func cells(t *Together, name string) string {
	var o []string
	for _, r := range t.Rows {
		if r.Name == name {
			for _, f := range r.Fits {
				c := f.Release
				if c == "" {
					c = "none"
				}
				if f.During {
					c += "*"
				}
				if f.Via > 0 {
					c += " via"
				}
				o = append(o, c)
			}
		}
	}
	return strings.Join(o, " ")
}

func TestTogether(t *testing.T) {
	r := analyze(t, snap("16.16", nil, "timescaledb@2.17.2", "pgaudit@16.0", "vector@0.7.0", "pgcrypto@1.3", "homemade@1.0"), 18)
	g := r.Together
	for name, want := range map[string]string{
		"timescaledb": "2.32.3 2.32.3 2.32.3 none", "pgaudit": "16.2 17.2* 18.1* 19.0*", "vector": "0.8.7 0.8.7 0.8.7 0.8.7",
	} {
		if got := cells(g, name); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
	if g.Highest != 18 || len(g.Holding) != 1 || g.Holding[0].Extension != "timescaledb" || g.Bundled != 1 || strings.Join(g.Unknown, "") != "homemade" || g.Tested != nil {
		t.Errorf("got %+v", g)
	}
	// The table and the plan must name the same releases.
	want(t, titles(r.Plan.Steps), "Update timescaledb 2.17.2 to 2.32.3", true)
	want(t, titles(r.Plan.Steps), "Update vector 0.7.0 to 0.8.7", true)
}

func TestTogetherShowsTheStopInBetween(t *testing.T) {
	g := analyze(t, snap("14.25", nil, "timescaledb@2.13.0", "postgis@3.4.2"), 18).Together
	if got := cells(g, "timescaledb"); !strings.HasSuffix(got, "2.32.3 via none") {
		t.Errorf("got %s", got)
	}
	if g.Highest != 18 {
		t.Errorf("highest is %d", g.Highest)
	}
}

func TestLoadOrder(t *testing.T) {
	s := snap("16.16", nil, "timescaledb@2.32.3", "pgaudit@16.2", "citus@12.1-1")
	s.Preload = []string{"pg_stat_statements", "pgaudit", "timescaledb", "citus"}
	r := analyze(t, s, 16)
	if got := strings.Join(r.Together.Preload, " "); got != "citus pg_stat_statements timescaledb pgaudit" {
		t.Errorf("got %s", got)
	}
	want(t, ids(r), "ORDER-timescaledb-pgauditorder", true)
	s.Preload = r.Together.Preload
	want(t, ids(analyze(t, s, 16)), "ORDER-", false)
}

func TestBugsBetweenTwoExtensions(t *testing.T) {
	want(t, ids(analyze(t, snap("16.16", nil, "timescaledb@2.30.3"), 16)), "TS-10418", false)
	want(t, ids(analyze(t, snap("16.16", nil, "timescaledb@2.30.3", "pgaudit@16.2"), 16)), "TS-10418", true)
	want(t, ids(analyze(t, snap("16.16", nil, "timescaledb@2.31.2", "pgaudit@16.2"), 16)), "TS-10418", false)
}

func TestStepsForPassingAVersion(t *testing.T) {
	bgw := func(e string) *inspect.Snapshot {
		s := snap("16.16", nil, e)
		s.Probes = map[string][]string{"pg_partman_bgw": {"pg_partman_bgw is preloaded"}}
		return s
	}
	old := titles(analyze(t, bgw("pg_partman@4.7.4"), 16).Plan.Steps)
	want(t, old, "Prepare for pg_partman 5", true)
	want(t, old, "pg_partman_bgw.role", true)
	if strings.Index(old, "Prepare for") > strings.Index(old, "5.5.1") {
		t.Errorf("preparation comes too late:\n%s", old)
	}
	want(t, titles(analyze(t, bgw("pg_partman@5.4.3"), 16).Plan.Steps), "Prepare for pg_partman 5", false)
	want(t, titles(analyze(t, bgw("pg_partman@5.5.0"), 16).Plan.Steps), "pg_partman_bgw.role", false)
	// Nobody who came after 2.20 and left before 2.24 has the old bloom filters.
	want(t, titles(analyze(t, snap("16.16", nil, "timescaledb@2.19.3"), 16).Plan.Steps), "slower lookups", false)
	want(t, titles(analyze(t, snap("16.16", nil, "timescaledb@2.21.0"), 16).Plan.Steps), "slower lookups", true)
}

func TestCombine(t *testing.T) {
	g, fs, err := Combine(set(t), 16, []string{"pgvector@0.7.0", "timescaledb", "pgaudit", "pgrouting", "Foo"})
	if err != nil {
		t.Fatal(err)
	}
	if cells(g, "vector") != "0.8.7 0.8.7 0.8.7 0.8.7" || strings.Join(g.Preload, " ") != "timescaledb pgaudit" || strings.Join(g.Unknown, "") != "foo" {
		t.Errorf("got %+v", g)
	}
	r := &Report{Findings: fs}
	want(t, ids(r), "CVE-2026-103484", true)
	want(t, ids(r), "dependency", true) // pgrouting without postgis
	for _, bad := range [][]string{{"postgis@"}, {"@1"}, {"postgis@x"}, {"vector", "pgvector"}} {
		if _, _, err := Combine(set(t), 16, bad); err == nil {
			t.Errorf("%v must be refused", bad)
		}
	}
	if _, _, err := Combine(set(t), 7, []string{"vector"}); err == nil {
		t.Error("an unknown major must be refused")
	}
}

// Once the TimescaleDB package is replaced, no other command works before its update.
func TestTimescaleUpdatesFirst(t *testing.T) {
	got := titles(analyze(t, snap("16.16", nil, "hypopg@1.4.0", "pg_partman@5.1.0", "timescaledb@2.17.2"), 18).Plan.Steps)
	ts := strings.Index(got, "Update timescaledb")
	if ts < 0 || ts > strings.Index(got, "Update hypopg") || ts > strings.Index(got, "Update pg_partman") {
		t.Errorf("got:\n%s", got)
	}
}

func TestTestedCombinationsAreNamed(t *testing.T) {
	s := snap("16.16", nil, "timescaledb@2.17.2", "postgis@3.4.2", "vector@0.7.0")
	if g := analyze(t, s, 18).Together; g.Tested == nil || g.Tested.From != 16 || g.Tested.To != 18 {
		t.Errorf("16 to 18 was tested, got %+v", g.Tested)
	}
	s.Databases[0].Extensions = append(s.Databases[0].Extensions, inspect.Extension{Name: "homemade", Version: "1.0"})
	if g := analyze(t, s, 18).Together; g.Tested != nil {
		t.Error("nobody tested homemade")
	}
	if g := analyze(t, snap("16.16", nil, "citus@12.1-1", "vector@0.7.0"), 18).Together; g.Tested != nil {
		t.Error("citus was not tested with vector")
	}
}

func TestLoadOrderInThePlan(t *testing.T) {
	s := snap("16.4", nil, "timescaledb@2.32.3", "pgaudit@16.0")
	s.Preload = []string{"pgaudit", "timescaledb"}
	p := analyze(t, s, 18).Plan
	got := titles(p.Steps)
	if o, m := strings.Index(got, "Change the load order"), strings.Index(got, "Update PostgreSQL 16.4"); o < 0 || o > m {
		t.Errorf("the new order needs a restart, so it goes before the minor update:\n%s", got)
	}
	// pgaudit changes during the upgrade, so what follows from it comes after.
	if strings.Index(got, "after: Then: Adding a foreign key") < strings.Index(got, "upgrade: ") {
		t.Errorf("a step of the last phase comes too early:\n%s", got)
	}
	for _, x := range p.Steps {
		if strings.Contains(x.Title, "alongside") {
			want(t, x.Detail, "(timescaledb, pgaudit)", true)
		}
	}
}

func TestPackagesBehindTheSQLVersion(t *testing.T) {
	cron := func(pkg string) *Report {
		s := snap("16.16", nil, "pg_cron@1.6")
		s.Databases[0].Extensions[0].Package = pkg
		return analyze(t, s, 16)
	}
	// Nobody can tell from SQL, so one finding asks, and no bug is claimed.
	want(t, ids(cron("")), "PACKAGE-pg_cronpackage", true)
	want(t, ids(cron("")), "CRON-370", false)
	// A setting proves 1.6.8 or later.
	if r := cron("1.6.8+"); len(r.Findings) != 0 || len(r.Plan.Steps) != 0 {
		t.Errorf("1.6.8 is current: %s / %s", ids(r), titles(r.Plan.Steps))
	}
	// Known for sure: name the bugs, and say to update the package.
	want(t, ids(cron("1.6.5")), "CRON-370", true)
	want(t, ids(cron("1.6.5")), "CRON-365", false)
	want(t, ids(cron("1.6.5")), "PACKAGE-", false)
	want(t, titles(cron("1.6.5").Plan.Steps), "Update the pg_cron package from 1.6.5 to 1.6.8", true)
}

func TestCombineTakesPackageVersions(t *testing.T) {
	g, fs, err := Combine(set(t), 16, []string{"pg_cron@1.6.4", "citus@12.1.10"})
	if err != nil {
		t.Fatal(err)
	}
	if cells(g, "pg_cron") == "none none none none" || !strings.HasPrefix(cells(g, "citus"), "12.1.18 ") {
		t.Errorf("got %+v", g.Rows)
	}
	want(t, ids(&Report{Findings: fs}), "CRON-370", true)
}

// Two databases with different versions still have one load order.
func TestLoadOrderIsReportedOnce(t *testing.T) {
	s := snap("14.25", nil, "timescaledb@2.13.0", "pgaudit@1.6.4")
	d := snap("14.25", nil, "timescaledb@2.13.1").Databases[0]
	d.Name = "other"
	s.Databases = append(s.Databases, d)
	s.Preload = []string{"pgaudit", "timescaledb"}
	r := analyze(t, s, 18)
	if n := strings.Count(ids(r), "ORDER-"); n != 1 {
		t.Errorf("reported %d times", n)
	}
	if r.Plan.Then == nil {
		t.Fatal("this path needs two upgrades")
	}
	want(t, titles(r.Plan.Steps), "Change the load order", true)
	want(t, titles(r.Plan.Then.Steps), "Change the load order", false) // done in the first one
}

func TestRepairsFollowAnEarlyUpdate(t *testing.T) {
	want(t, titles(analyze(t, snap("16.4", nil, "timescaledb@2.21.0"), 16).Plan.Steps), "Then: Merging chunks with different", true)
}

// TimescaleDB 2.15.0 stores a regprocedure in its own catalog. Telling people to alter that
// table would break the extension.
func TestTablesOfAnExtensionAreNotYoursToChange(t *testing.T) {
	own := "_timescaledb_catalog.continuous_aggs_bucket_function.bucket_func" + inspect.PartOf + "timescaledb"
	p := analyze(t, snap("16.16", map[string][]string{"reg_columns": {own}}, "timescaledb@2.15.0"), 18).Plan
	if len(p.Blockers) != 0 {
		t.Errorf("updating solves it, got %s", titles(p.Blockers))
	}
	want(t, titles(p.Steps), "before: timescaledb itself is affected", true)
	p = analyze(t, snap("16.16", map[string][]string{"reg_columns": {own, "public.jobs.handler"}}, "timescaledb@2.32.3"), 18).Plan
	if len(p.Blockers) != 2 || strings.Contains(strings.Join(p.Blockers[1].Objects, ""), "timescaledb") {
		t.Errorf("got %+v", p.Blockers)
	}
}
