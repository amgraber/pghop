package inspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/amgraber/pghop/rules"
)

func TestEveryProbeIsImplemented(t *testing.T) {
	derived := []string{"checksums_off", "text_index_non_libc", "third_party"} // worked out from other fields
	for p := range rules.Probes {
		_, a := indexProbes[p]
		_, c := objectProbes[p]
		_, b := clusterProbes[p]
		if !a && !b && !c && !slices.Contains(derived, p) {
			t.Errorf("rules may ask for %q, but nothing checks it", p)
		}
	}
}

func TestWithSettings(t *testing.T) {
	for _, c := range []struct{ dsn, db, want string }{
		{"postgres://u:p%40ss@h/a?sslmode=disable", "b c", "postgres://u:p%40ss@h/b%20c?"},
		{"host=h dbname=a", `it's \ odd`, `dbname='it\'s \\ odd'`},
		{"", "", "application_name=pghop"},
	} {
		got, err := withSettings(c.dsn, c.db)
		if err != nil || !strings.Contains(got, c.want) {
			t.Errorf("got %q %v", got, err)
		}
	}
	if _, err := withSettings("postgres://u:s%zzecret@h/x", ""); err == nil || strings.Contains(err.Error(), "ecret") {
		t.Errorf("a parse error must not show the password: %v", err)
	}
}

// TestCluster runs against a real server, as a superuser. It creates and drops two
// databases and a role.
func TestCluster(t *testing.T) {
	dsn := os.Getenv("PGHOP_TEST_DSN")
	if dsn == "" {
		t.Skip("PGHOP_TEST_DSN is not set")
	}
	ctx := context.Background()
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	exec := func(db *sql.DB, q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const odd = `pghop it's "odd"`
	drop := func() {
		for _, q := range []string{`DROP DATABASE IF EXISTS pghop_it`, `DROP DATABASE IF EXISTS "pghop it's ""odd"""`, `DROP ROLE IF EXISTS pghop_it_role`} {
			_, _ = admin.ExecContext(ctx, q)
		}
	}
	drop()
	defer drop()
	var num int
	if err := admin.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&num); err != nil {
		t.Fatal(err)
	}
	icu := num >= 150000
	create := `CREATE DATABASE pghop_it TEMPLATE template0 ENCODING 'UTF8'`
	if icu {
		create += ` LOCALE_PROVIDER icu ICU_LOCALE 'en' LOCALE 'C'`
	} else {
		create += ` LOCALE 'C'`
	}
	exec(admin, create)
	exec(admin, `CREATE DATABASE "pghop it's ""odd"""`)
	exec(admin, `CREATE ROLE pghop_it_role`)
	exec(admin, `ALTER ROLE pghop_it_role SET max_parallel_workers_per_gather = 0`)
	db, err := sql.Open("postgres", mustDSN(t, dsn, "pghop_it"))
	if err != nil {
		t.Fatal(err)
	}
	exec(db, `
CREATE EXTENSION cube; CREATE EXTENSION earthdistance; CREATE EXTENSION pg_trgm; CREATE EXTENSION btree_gist;
CREATE DOMAIN proc AS regproc;
CREATE TABLE t (id int PRIMARY KEY, email text UNIQUE, code text COLLATE "C", b bpchar, n char(5), i interval,
	ip inet, f float8, tags text[], p proc[], ok regclass);
CREATE INDEX "Odd Idx" ON t (lower(email));
CREATE INDEX code_i ON t (code); CREATE INDEX hash_i ON t USING hash (email); CREATE INDEX pat_i ON t (email text_pattern_ops);
CREATE INDEX b_i ON t (b); CREATE INDEX n_i ON t (n); CREATE INDEX i_i ON t (i); CREATE INDEX brin_i ON t USING brin (id);
CREATE INDEX ip_i ON t USING gist (ip gist_inet_ops); CREATE INDEX f_i ON t USING gist (f gist_float8_ops);
CREATE INDEX tr_i ON t USING gist (email gist_trgm_ops); CREATE INDEX tags_i ON t USING gin (tags);
CREATE VIEW v_stat AS SELECT pid, state FROM pg_stat_activity;
CREATE FUNCTION f_stat() RETURNS bigint LANGUAGE sql AS 'SELECT count(*) FROM pg_database';
CREATE VIEW v_plain AS SELECT id AS pg_id FROM t;
-- A function planted by the database owner must not run in place of the real one.
CREATE FUNCTION public.format(text, name, name) RETURNS text LANGUAGE sql AS $$SELECT 'planted'$$;
ALTER DATABASE pghop_it SET search_path = public, pg_catalog;`)
	_ = db.Close()

	s, err := Cluster(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	var d *Database
	seen := false
	for i := range s.Databases {
		if s.Databases[i].Name == "pghop_it" {
			d = &s.Databases[i]
		}
		seen = seen || s.Databases[i].Name == odd
	}
	if d == nil || !seen {
		t.Fatalf("missing databases, skipped %v", s.Skipped)
	}
	if !slices.Contains(s.Settings, "max_parallel_workers_per_gather") {
		t.Errorf("a setting changed for a role is missing from %v", s.Settings)
	}
	for p, want := range map[string]string{
		"btree_bpchar": "[public.b_i]", "btree_interval": "[public.i_i]", "brin": "[public.brin_i]",
		"btree_gist_inet": "[public.ip_i]", "btree_gist_float": "[public.f_i]", "gist_trgm": "[public.tr_i]",
		"gin": "[public.tags_i]", "gist": "[public.f_i public.ip_i public.tr_i]",
		"reg_columns": "[public.t.p]", "aclitem_columns": "[]", "trgm_index": "[public.tr_i]", "invalid_indexes": "[]", "many_objects": "[]",
	} {
		if got := fmt.Sprint(d.Probes[p]); got != want {
			t.Errorf("%s: got %s, want %s", p, got, want)
		}
	}
	if len(s.Unchecked) > 0 || s.Limited || s.Standby || s.Taken == "" {
		t.Errorf("unexpected: %v limited=%v standby=%v taken=%q", s.Unchecked, s.Limited, s.Standby, s.Taken)
	}
	uses := map[string]CatalogUse{}
	for _, u := range d.Catalog {
		uses[u.Name] = u
	}
	if u := uses["public.v_stat"]; u.Kind != "view" || !slices.Contains(u.Names, "pg_stat_activity") || !slices.Contains(u.Names, "pg_stat_activity.state") {
		t.Errorf("v_stat: %+v", u)
	}
	if u := uses["public.f_stat()"]; u.Kind != "function" || !slices.Contains(u.Names, "pg_database") {
		t.Errorf("f_stat: %+v", u)
	}
	if u, ok := uses["public.v_plain"]; ok {
		t.Errorf("a view that uses no system catalog was listed: %+v", u)
	}
	for _, e := range d.Extensions {
		if e.Name == "earthdistance" && fmt.Sprint(e.Requires) != "[cube]" {
			t.Errorf("earthdistance requires cube, got %v", e.Requires)
		}
	}
	if !icu {
		return
	}
	if len(d.Collations) != 1 || d.Collations[0].Recorded == "" || d.Collations[0].Recorded != d.Collations[0].Actual {
		t.Fatalf("got %+v", d.Collations)
	}
	if got := fmt.Sprint(d.Collations[0].Indexes); got != `[public."Odd Idx" public.b_i public.n_i public.t_email_key public.tags_i]` {
		t.Errorf("text indexes: got %s", got)
	}
}

func testConn(t *testing.T) *conn {
	t.Helper()
	dsn := os.Getenv("PGHOP_TEST_DSN")
	if dsn == "" {
		t.Skip("PGHOP_TEST_DSN is not set")
	}
	c, err := connect(context.Background(), dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	return c
}

func TestReadOnly(t *testing.T) {
	c := testConn(t)
	if _, err := c.ExecContext(context.Background(), `CREATE TABLE pghop_must_fail (x int)`); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("got %v", err)
	}
}

// One refused check must cost only itself, whichever position it is in.
func TestBatchIsolatesFailures(t *testing.T) {
	ctx, c := context.Background(), testConn(t)
	for bad := 0; bad < 3; bad++ {
		var got []string
		qs := make([]query, 3)
		for i := range qs {
			qs[i] = query{fmt.Sprint("q", i), fmt.Sprintf("SELECT 'r%d'", i), func(r *sql.Rows) error { return scanStr(r, &got) }}
		}
		qs[bad].sql = "SELECT (1 / (random() * 0)::int)::text"
		failed := c.batch(ctx, qs)
		if len(failed) != 1 || !strings.HasPrefix(failed[0], qs[bad].name+":") || len(got) != 2 {
			t.Errorf("bad query %d: failed %v, got %v", bad, failed, got)
		}
	}
	out := map[string][]string{}
	failed := c.probes(ctx, map[string]string{"good": "SELECT 'x'", "bad": "SELECT nope FROM pg_class", "good2": "SELECT 'y'"}, out)
	if len(failed) != 1 || !strings.HasPrefix(failed[0], "bad:") || fmt.Sprint(out) != "map[good:[x] good2:[y]]" {
		t.Errorf("failed %v, got %v", failed, out)
	}
}

func mustDSN(t *testing.T, dsn, db string) string {
	t.Helper()
	s, err := withSettings(dsn, db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReplacedLibraryIsExplained(t *testing.T) {
	err := explain(errors.New(`connect: pq: could not access file "$libdir/timescaledb-2.17.1": No such file or directory`))
	if !strings.Contains(err.Error(), "ALTER EXTENSION timescaledb UPDATE") || !strings.Contains(err.Error(), "2.17.1 is gone") {
		t.Errorf("got %v", err)
	}
	if other := errors.New("no route to host"); !errors.Is(explain(other), other) || explain(other).Error() != other.Error() {
		t.Error("other errors must stay as they are")
	}
}
