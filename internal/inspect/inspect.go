// Package inspect reads what pghop needs from a live cluster, read-only.
package inspect

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/lib/pq"
)

// Format is the snapshot layout this version writes and the newest it can read.
const Format = 1

// Snapshot is everything the analysis uses. It holds no table data, only
// versions, extension names and index names.
type Snapshot struct {
	Format      int    `json:"format"`
	Version     string `json:"version"`      // "16.16"
	FullVersion string `json:"full_version"` // version()
	Checksums   bool   `json:"checksums"`
	Managed     string `json:"managed,omitempty"`
	// Settings names the settings changed from their defaults. Values are left out because
	// they can hold secrets.
	Settings []string `json:"settings,omitempty"`
	// Probes holds cluster-wide checks: probe name to what it found.
	Probes    map[string][]string `json:"probes,omitempty"`
	Databases []Database          `json:"databases"`
	Skipped   []string            `json:"skipped,omitempty"` // databases that could not be read
}

// Database holds one database's extensions and probe hits.
type Database struct {
	Name       string              `json:"name"`
	NonLibc    bool                `json:"non_libc,omitempty"`
	Extensions []Extension         `json:"extensions"`
	Collations []Collation         `json:"collations,omitempty"`
	Probes     map[string][]string `json:"probes,omitempty"` // probe name to index names
}

// Collation is a text sort order that comes from glibc or ICU, with the indexes using it.
// Built-in orders such as C never change, so they are left out.
type Collation struct {
	Name     string   `json:"name"`
	Default  bool     `json:"default,omitempty"`  // the database's own default
	Recorded string   `json:"recorded,omitempty"` // library version when it was created
	Actual   string   `json:"actual,omitempty"`   // library version now
	Indexes  []string `json:"indexes,omitempty"`
}

// Extension is one installed extension.
type Extension struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Available string `json:"available,omitempty"` // default version of the files on the server
	// Requires lists the installed extensions this one depends on.
	Requires []string `json:"requires,omitempty"`
	// AvailableRequires lists what the Available version needs, installed or not.
	AvailableRequires []string `json:"available_requires,omitempty"`
	// Libs holds system library versions the extension reports, such as geos.
	Libs map[string]string `json:"libs,omitempty"`
}

const textIndex = `(o.opcname IN ('gin_trgm_ops', 'gist_trgm_ops', 'tsvector_ops')
	OR def.txt ~* 'to_tsvector')`

// Probe names must match rules.Probes. An index probe is a condition on one index column.
var indexProbes = map[string]string{
	"gin":                 `am.amname = 'gin'`,
	"gist_trgm":           `o.opcname = 'gist_trgm_ops'`,
	"btree_bpchar":        `am.amname = 'btree' AND a.atttypid = 'bpchar'::regtype AND a.atttypmod = -1`,
	"btree_gist_inet":     `am.amname = 'gist' AND o.opcname IN ('gist_inet_ops', 'gist_cidr_ops')`,
	"text_index":          textIndex,
	"fuzzystrmatch_index": `def.txt ~* '(metaphone|soundex|difference)\('`,
	"hnsw":                `am.amname = 'hnsw'`,
	"geography":           `o.opcname ~ 'geography'`,
	"gist":                `am.amname = 'gist'`,
	"brin":                `am.amname = 'brin'`,
	"btree_interval":      `am.amname = 'btree' AND a.atttypid = 'interval'::regtype`,
	"btree_gist_float":    `am.amname = 'gist' AND o.opcname IN ('gist_float4_ops', 'gist_float8_ops')`,
	"ltree_index":         `o.opcname ~ 'ltree'`,
}

// An object probe is a query that returns one name per row.
var objectProbes = map[string]string{
	"reg_columns":     typeColumns(`'regcollation', 'regconfig', 'regdictionary', 'regnamespace', 'regoper', 'regoperator', 'regproc', 'regprocedure'`),
	"aclitem_columns": typeColumns(`'aclitem'`),
	// A child column that allows NULL where its parent does not. pg_upgrade to 18 or later stops on it.
	"not_null_inheritance": `SELECT format('%I.%I.%I', n.nspname, c.relname, ac.attname)
		FROM pg_inherits i JOIN pg_attribute ac ON ac.attrelid = i.inhrelid
		JOIN pg_attribute ap ON ap.attrelid = i.inhparent AND ap.attname = ac.attname
		JOIN pg_class c ON c.oid = ac.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE ap.attnum > 0 AND ap.attnotnull AND NOT ac.attnotnull AND NOT ac.attisdropped`,
}

// indexQuery runs every index probe in one pass over the catalog.
func indexQuery() string {
	var conds []string
	for name, cond := range indexProbes {
		conds = append(conds, "('"+name+"', "+cond+")")
	}
	return `
SELECT DISTINCT p.name, format('%I.%I', n.nspname, c.relname)
FROM pg_index i
JOIN pg_class c ON c.oid = i.indexrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_am am ON am.oid = c.relam
CROSS JOIN LATERAL (SELECT CASE WHEN i.indexprs IS NOT NULL THEN pg_get_indexdef(i.indexrelid) ELSE '' END OFFSET 0) def(txt)
CROSS JOIN LATERAL unnest(i.indclass::oid[]) WITH ORDINALITY k(opc, pos)
JOIN pg_opclass o ON o.oid = k.opc
JOIN pg_attribute a ON a.attrelid = i.indexrelid AND a.attnum = k.pos
CROSS JOIN LATERAL (VALUES ` + strings.Join(conds, ", ") + `) p(name, hit)
WHERE n.nspname NOT IN ('pg_catalog', 'pg_toast', 'information_schema') AND p.hit
ORDER BY 1, 2`
}

// union joins object probes into one query, to save a network round trip for each.
func union(queries map[string]string) string {
	var parts []string
	for name, q := range queries {
		parts = append(parts, "SELECT '"+name+"', x.n FROM ("+q+") x(n)")
	}
	return strings.Join(parts, "\nUNION ALL\n") + "\nORDER BY 1, 2"
}

// runProbes reads (probe, object) rows into out.
func runProbes(ctx context.Context, db *sql.DB, q string, out map[string][]string) error {
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return fmt.Errorf("probes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name, object string
		if err := rows.Scan(&name, &object); err != nil {
			return err
		}
		out[name] = append(out[name], object)
	}
	return rows.Err()
}

// settings lists what the config files, the command line or ALTER DATABASE/ROLE changed.
const settings = `
SELECT CASE WHEN name = 'standard_conforming_strings' AND setting = 'off' THEN name || '=off' ELSE name END
FROM pg_settings WHERE source NOT IN ('default', 'override', 'client', 'session')
UNION
SELECT CASE WHEN c = 'standard_conforming_strings=off' THEN c ELSE split_part(c, '=', 1) END
FROM pg_db_role_setting, unnest(setconfig) c
ORDER BY 1`

var clusterProbes = map[string]string{
	"prepared_xacts":   `SELECT gid || ' in ' || database FROM pg_prepared_xacts`,
	"closed_databases": `SELECT datname::text FROM pg_database WHERE NOT datallowconn AND datname <> 'template0'`,
	"logical_slots":    `SELECT slot_name::text FROM pg_replication_slots WHERE slot_type = 'logical' AND NOT temporary`,
	"standbys": `SELECT coalesce(nullif(r.application_name, ''), 'unnamed') FROM pg_stat_replication r
		WHERE NOT EXISTS (SELECT FROM pg_replication_slots s WHERE s.active_pid = r.pid AND s.slot_type = 'logical')
		AND r.application_name <> 'pg_basebackup'`,
	"newline_names": `SELECT quote_literal(n) FROM (SELECT datname::text FROM pg_database UNION SELECT rolname::text FROM pg_roles
		UNION SELECT spcname::text FROM pg_tablespace) x(n) WHERE n ~ '[\r\n]'`,
}

// typeColumns finds stored columns of a type, also through domains, arrays, ranges and
// composite types, the way pg_upgrade does.
func typeColumns(names string) string {
	return `
WITH RECURSIVE oids AS (
	SELECT t.oid FROM pg_type t WHERE t.typnamespace = 'pg_catalog'::regnamespace AND t.typname IN (` + names + `)
	UNION
	SELECT * FROM (
		WITH x AS (SELECT oid FROM oids)
		SELECT t.oid FROM pg_type t, x WHERE t.typbasetype = x.oid AND t.typtype = 'd'
		UNION ALL SELECT t.oid FROM pg_type t, x WHERE t.typelem = x.oid AND t.typtype = 'b'
		UNION ALL SELECT t.oid FROM pg_type t, pg_class c, pg_attribute a, x
			WHERE t.typtype = 'c' AND t.oid = c.reltype AND c.oid = a.attrelid AND NOT a.attisdropped AND a.atttypid = x.oid
		UNION ALL SELECT t.oid FROM pg_type t, pg_range r, x WHERE t.typtype = 'r' AND r.rngtypid = t.oid AND r.rngsubtype = x.oid
	) y
)
SELECT format('%I.%I.%I', n.nspname, c.relname, a.attname)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid
WHERE NOT a.attisdropped AND a.atttypid IN (SELECT oid FROM oids) AND c.relkind IN ('r', 'm', 'i')
AND n.nspname !~ '^pg_(toast_)?temp_' AND n.nspname NOT IN ('pg_catalog', 'information_schema')`
}

// parallel is how many databases are read at once.
const parallel = 4

// Cluster inspects every connectable database reachable with the given DSN.
func Cluster(ctx context.Context, dsn string) (*Snapshot, error) {
	db, err := open(dsn, "")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var num int
	var checksums string
	s := &Snapshot{Format: Format}
	err = db.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int, version(),
		current_setting('data_checksums')`).Scan(&num, &s.FullVersion, &checksums)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if num < 120000 {
		return nil, fmt.Errorf("PostgreSQL 12 or later is required, found %d", num)
	}
	s.Version = fmt.Sprintf("%d.%d", num/10000, num%10000)
	s.Checksums = checksums == "on"
	if err := db.QueryRowContext(ctx, `SELECT coalesce((SELECT CASE
		WHEN name LIKE 'rds.%' THEN 'Amazon RDS or Aurora'
		WHEN name LIKE 'cloudsql.%' THEN 'Google Cloud SQL'
		WHEN name LIKE 'azure.%' THEN 'Azure Database' END
		FROM pg_settings WHERE name ~ '^(rds|cloudsql|azure)\.' LIMIT 1), '')`).Scan(&s.Managed); err != nil {
		return nil, err
	}
	if s.Settings, err = strs(ctx, db, settings); err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	s.Probes = map[string][]string{}
	if err := runProbes(ctx, db, union(clusterProbes), s.Probes); err != nil {
		return nil, err
	}
	names, err := strs(ctx, db, `SELECT datname FROM pg_database WHERE datallowconn AND datname <> 'template1' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	// A few databases at a time: quick over a slow network, and still only a handful of connections.
	found, errs := make([]*Database, len(names)), make([]error, len(names))
	slot := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			found[i], errs[i] = database(ctx, dsn, n, num)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("stopped before every database was read: %w", err)
	}
	for i, n := range names {
		if errs[i] != nil {
			s.Skipped = append(s.Skipped, fmt.Sprintf("%s: %v", n, errs[i]))
			continue
		}
		s.Databases = append(s.Databases, *found[i])
	}
	if len(s.Databases) == 0 {
		return nil, fmt.Errorf("no database could be read: %s", strings.Join(s.Skipped, "; "))
	}
	return s, nil
}

func database(ctx context.Context, dsn, name string, num int) (*Database, error) {
	db, err := open(dsn, name)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	d := &Database{Name: name, Probes: map[string][]string{}}
	rows, err := db.QueryContext(ctx, `SELECT e.extname, e.extversion, coalesce(a.default_version, ''),
		ARRAY(SELECT r.extname::text FROM pg_depend p JOIN pg_extension r ON r.oid = p.refobjid
			WHERE p.classid = 'pg_extension'::regclass AND p.objid = e.oid
			AND p.refclassid = 'pg_extension'::regclass ORDER BY 1),
		coalesce((SELECT v.requires::text[] FROM pg_available_extension_versions v
			WHERE v.name = e.extname AND v.version = a.default_version), '{}')
		FROM pg_extension e LEFT JOIN pg_available_extensions a ON a.name = e.extname ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e Extension
		if err := rows.Scan(&e.Name, &e.Version, &e.Available, pq.Array(&e.Requires), pq.Array(&e.AvailableRequires)); err != nil {
			return nil, err
		}
		d.Extensions = append(d.Extensions, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range d.Extensions {
		if err := libVersions(ctx, db, &d.Extensions[i]); err != nil {
			return nil, err
		}
	}
	if d.Collations, err = collations(ctx, db, num); err != nil {
		return nil, fmt.Errorf("collations: %w", err)
	}
	// datlocprovider exists from PostgreSQL 15; to_jsonb keeps the query valid before that.
	if err := db.QueryRowContext(ctx, `SELECT coalesce(to_jsonb(d)->>'datlocprovider', 'c') <> 'c'
		FROM pg_database d WHERE datname = current_database()`).Scan(&d.NonLibc); err != nil {
		return nil, err
	}
	if err := runProbes(ctx, db, indexQuery(), d.Probes); err != nil {
		return nil, err
	}
	if err := runProbes(ctx, db, union(objectProbes), d.Probes); err != nil {
		return nil, err
	}
	return d, nil
}

// collationQuery lists the library sort orders in use. %s reads the current version of
// the database default, which only PostgreSQL 15 and later can report.
const collationQuery = `
WITH db AS (
	SELECT coalesce(to_jsonb(d)->>'datlocprovider', 'c') AS provider, d.datcollate::text AS locale,
		to_jsonb(d)->>'datcollversion' AS recorded, %s AS actual
	FROM pg_database d WHERE d.datname = current_database()
), co AS (
	SELECT c.oid, false AS is_default, format('%%I.%%I', n.nspname, c.collname) AS name, c.collprovider::text AS provider,
		coalesce(c.collcollate::text, '') AS locale, c.collversion AS recorded,
		c.collisdeterministic AS deterministic
	FROM pg_collation c JOIN pg_namespace n ON n.oid = c.collnamespace WHERE c.collprovider <> 'd'
	UNION ALL
	SELECT c.oid, true, 'database default', db.provider, db.locale, db.recorded, true
	FROM pg_collation c CROSS JOIN db WHERE c.collprovider = 'd'
), idx AS (
	SELECT DISTINCT k.coll, format('%%I.%%I', n.nspname, c.relname) AS name
	FROM pg_index i
	JOIN pg_class c ON c.oid = i.indexrelid AND c.relkind = 'i'
	JOIN pg_namespace n ON n.oid = c.relnamespace
	JOIN pg_am am ON am.oid = c.relam
	CROSS JOIN LATERAL unnest(i.indcollation::oid[], i.indclass::oid[]) k(coll, opc)
	JOIN pg_opclass o ON o.oid = k.opc
	JOIN co ON co.oid = k.coll
	WHERE n.nspname NOT IN ('pg_catalog', 'pg_toast', 'information_schema')
	AND (am.amname <> 'hash' OR NOT co.deterministic)
	AND o.opcname !~ '(_pattern_ops|_trgm_ops)$'
)
SELECT co.name, co.is_default, coalesce(co.recorded, ''),
	coalesce(CASE WHEN co.is_default THEN (SELECT actual FROM db) ELSE pg_collation_actual_version(co.oid) END, ''),
	ARRAY(SELECT idx.name FROM idx WHERE idx.coll = co.oid ORDER BY 1)
FROM co
WHERE co.provider IN ('c', 'i')
AND NOT (co.provider = 'c' AND co.locale ~ '^(C|POSIX)(\.|$)')
AND (co.is_default OR EXISTS (SELECT FROM idx WHERE idx.coll = co.oid))
ORDER BY co.is_default DESC, co.name`

func collations(ctx context.Context, db *sql.DB, num int) ([]Collation, error) {
	actual := "NULL::text"
	if num >= 150000 {
		actual = "pg_database_collation_actual_version(d.oid)"
	}
	rows, err := db.QueryContext(ctx, fmt.Sprintf(collationQuery, actual))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Collation
	for rows.Next() {
		var c Collation
		if err := rows.Scan(&c.Name, &c.Default, &c.Recorded, &c.Actual, pq.Array(&c.Indexes)); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// libFuncs maps an extension to the function that reports each library's version.
var libFuncs = map[string]map[string]string{"postgis": {"geos": "postgis_geos_version"}}

func libVersions(ctx context.Context, db *sql.DB, e *Extension) error {
	for lib, fn := range libFuncs[e.Name] {
		// Only call the function if it belongs to the extension, never a lookalike.
		var call string
		err := db.QueryRowContext(ctx, `SELECT format('SELECT %I.%I()', n.nspname, p.proname)
			FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
			JOIN pg_depend d ON d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e'
			JOIN pg_extension x ON d.refclassid = 'pg_extension'::regclass AND d.refobjid = x.oid
			WHERE x.extname = $1 AND p.proname = $2 AND p.pronargs = 0`, e.Name, fn).Scan(&call)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return err
		}
		var v sql.NullString
		if err := db.QueryRowContext(ctx, call).Scan(&v); err != nil || !v.Valid {
			continue // a broken library must not stop the scan; the version stays unknown
		}
		if e.Libs == nil {
			e.Libs = map[string]string{}
		}
		e.Libs[lib] = v.String
	}
	return nil
}

func strs(ctx context.Context, db *sql.DB, q string) ([]string, error) {
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// open connects with every session forced read-only.
func open(dsn, dbname string) (*sql.DB, error) {
	full, err := withSettings(dsn, dbname)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("postgres", full)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func withSettings(dsn, dbname string) (string, error) {
	set := [][2]string{{"default_transaction_read_only", "on"}, {"statement_timeout", "30000"}, {"application_name", "pghop"}}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", fmt.Errorf("the connection URL could not be parsed") // the error text could hold a password
		}
		q := u.Query()
		for _, kv := range set {
			q.Set(kv[0], kv[1])
		}
		if dbname != "" {
			u.Path = "/" + dbname
			u.RawPath = ""
			q.Del("dbname")
		}
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	quote := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	for _, kv := range set {
		dsn += fmt.Sprintf(" %s=%s", kv[0], kv[1])
	}
	if dbname != "" {
		dsn += fmt.Sprintf(" dbname='%s'", quote.Replace(dbname))
	}
	return strings.TrimSpace(dsn), nil
}
