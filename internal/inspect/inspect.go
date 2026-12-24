// Package inspect reads what pghop needs from a live cluster, read-only.
package inspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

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
	// Unchecked lists single checks that failed. The rest of the scan is still valid.
	Unchecked []string `json:"unchecked,omitempty"`
	Taken     string   `json:"taken,omitempty"`   // when the scan ran, RFC 3339
	Standby   bool     `json:"standby,omitempty"` // scanned a standby, which cannot see its siblings
	Limited   bool     `json:"limited,omitempty"` // the role lacks pg_monitor, so some views were partly empty
	Preload   []string `json:"preload,omitempty"` // shared_preload_libraries
	Offline   bool     `json:"-"`                 // made up from a list of names, not read from a server
}

// Database holds one database's extensions and probe hits.
type Database struct {
	Name       string              `json:"name"`
	NonLibc    bool                `json:"non_libc,omitempty"`
	Extensions []Extension         `json:"extensions"`
	Collations []Collation         `json:"collations,omitempty"`
	Probes     map[string][]string `json:"probes,omitempty"` // probe name to index names
	// Catalog lists the user's views and functions that read system catalogs.
	Catalog []CatalogUse `json:"catalog,omitempty"`
}

// CatalogUse is a user view or function with the system names its text contains.
type CatalogUse struct {
	Kind  string   `json:"kind"` // view, atomic (a function PostgreSQL stores parsed) or function
	Name  string   `json:"name"`
	Names []string `json:"names"`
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
	// Package is the installed release when Version does not name it. "1.6.8+" means at least that.
	Package string `json:"package,omitempty"`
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
	"spgist_postgis":      `am.amname = 'spgist' AND o.opcname ~ 'geometry|geography'`,
	"gist":                `am.amname = 'gist'`,
	"brin":                `am.amname = 'brin'`,
	"btree_interval":      `am.amname = 'btree' AND a.atttypid = 'interval'::regtype`,
	"btree_gist_float":    `am.amname = 'gist' AND o.opcname IN ('gist_float4_ops', 'gist_float8_ops')`,
	"ltree_index":         `o.opcname ~ 'ltree'`,
	"trgm_index":          `o.opcname IN ('gin_trgm_ops', 'gist_trgm_ops')`,
	"invalid_indexes":     `NOT i.indisvalid AND c.relkind = 'i'`,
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
	"partition_no_inherit": `SELECT conrelid::regclass || '.' || conname FROM pg_constraint
		WHERE contype = 'n' AND connoinherit AND conrelid IN (SELECT oid FROM pg_class WHERE relkind = 'p')`,
	"encoding_conversions": `SELECT format('%I.%I', n.nspname, c.conname) FROM pg_conversion c
		JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.oid >= 16384`,
	"postfix_operators": `SELECT oid::regoperator::text FROM pg_operator WHERE oid >= 16384 AND oprright = 0 AND oprleft <> 0`,
	"old_polymorphics": `SELECT a.aggfnoid::regprocedure::text FROM pg_aggregate a JOIN pg_proc f ON f.oid IN (a.aggtransfn, a.aggfinalfn)
		WHERE a.aggfnoid >= 16384 AND a.aggtranstype IN ('anyarray'::regtype, 'anyelement'::regtype) AND ` + polymorphic + `
		UNION SELECT o.oid::regoperator::text FROM pg_operator o JOIN pg_proc f ON f.oid = o.oprcode
		WHERE o.oid >= 16384 AND o.oprleft IN ('anyarray'::regtype, 'anyelement'::regtype) AND ` + polymorphic,
	"postgis_topology": `SELECT 'version ' || extversion FROM pg_extension WHERE extname = 'postgis_topology'`,
	"hypercore_tables": `SELECT format('%I.%I', n.nspname, c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_am am ON am.oid = c.relam WHERE am.amname = 'hypercore'`,
	"many_objects": `SELECT count(*) || ' tables, indexes and other relations' FROM pg_class HAVING count(*) > 50000`,
	"large_objects": `SELECT CASE count(*) WHEN 1000000 THEN 'at least ' ELSE '' END || count(*) || ' large objects'
		FROM (SELECT FROM pg_largeobject_metadata LIMIT 1000000) x HAVING count(*) > 10000`,
	"subscriptions_not_ready": `SELECT srrelid::regclass::text FROM pg_subscription_rel WHERE srsubstate NOT IN ('i', 'r')`,
	// ALTER EXTENSION UPDATE cannot replace a view that other views select from.
	"extension_views": `SELECT DISTINCT format('%I.%I on %s', n.nspname, v.relname, b.relname)
		FROM pg_depend d JOIN pg_rewrite r ON d.classid = 'pg_rewrite'::regclass AND r.oid = d.objid
		JOIN pg_class v ON v.oid = r.ev_class AND v.relkind IN ('v', 'm') JOIN pg_namespace n ON n.oid = v.relnamespace
		JOIN pg_class b ON d.refclassid = 'pg_class'::regclass AND b.oid = d.refobjid AND b.oid <> v.oid AND b.relkind = 'v'
		WHERE EXISTS (SELECT FROM pg_depend x WHERE x.classid = 'pg_class'::regclass AND x.objid = b.oid AND x.deptype = 'e')
		AND NOT EXISTS (SELECT FROM pg_depend x WHERE x.classid = 'pg_class'::regclass AND x.objid = v.oid AND x.deptype = 'e')`,
}

// polymorphic matches functions whose argument types changed in PostgreSQL 14.
const polymorphic = `f.pronamespace = 'pg_catalog'::regnamespace AND f.proname IN ('array_append', 'array_cat', 'array_prepend',
	'array_remove', 'array_replace', 'array_position', 'array_positions', 'width_bucket')
	AND f.proargtypes::oid[] && ARRAY['anyarray'::regtype, 'anyelement'::regtype]::oid[]`

// catalogUse finds views and functions whose text names system relations, their columns or
// system functions. %s is how to read a function body that is stored parsed.
const catalogUse = `
WITH v AS MATERIALIZED ( -- filtered first, because reading a definition is slow
	SELECT c.oid, format('%%I.%%I', n.nspname, c.relname) AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE c.relkind IN ('v', 'm') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast_)?temp_'
	AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
), p AS MATERIALIZED (
	SELECT p.oid, p.prosrc FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang
	WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND l.lanname NOT IN ('c', 'internal')
	AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
), src AS (
	SELECT 'view' AS kind, name, pg_get_viewdef(oid) AS txt FROM v
	UNION ALL
	SELECT CASE WHEN f.body IS NULL THEN 'function' ELSE 'atomic' END, p.oid::regprocedure::text, coalesce(f.body, p.prosrc)
	FROM p CROSS JOIN LATERAL (SELECT %s) f(body)
), word AS (
	SELECT DISTINCT kind, name, m[1] AS w FROM src, regexp_matches(txt, '[a-z_][a-z0-9_]*', 'g') m WHERE txt LIKE '%%pg\_%%'
), rel AS (
	SELECT oid, relname::text AS w FROM pg_class WHERE relnamespace = 'pg_catalog'::regnamespace AND relkind IN ('r', 'v')
), known AS (
	SELECT w.kind, w.name, w.w FROM word w JOIN rel USING (w)
	UNION SELECT w.kind, w.name, w.w || '()' FROM word w
		JOIN (SELECT DISTINCT proname::text AS w FROM pg_proc WHERE pronamespace = 'pg_catalog'::regnamespace AND proname LIKE 'pg\_%%') f USING (w)
	UNION SELECT w.kind, w.name, r.w || '.' || w.w FROM word w JOIN word x USING (kind, name) JOIN rel r ON r.w = x.w
		JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND a.attname = w.w
)
SELECT kind, name, array_agg(w ORDER BY w) FROM known GROUP BY 1, 2 ORDER BY 1, 2`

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
	"logical_slots":    `SELECT slot_name || ' (' || plugin || ')' FROM pg_replication_slots WHERE slot_type = 'logical' AND NOT temporary`,
	"standbys": `SELECT coalesce(nullif(r.application_name, ''), 'unnamed') FROM pg_stat_replication r
		WHERE NOT EXISTS (SELECT FROM pg_replication_slots s WHERE s.active_pid = r.pid AND s.slot_type = 'logical')
		AND r.application_name <> 'pg_basebackup'`,
	"newline_names": `SELECT quote_literal(n) FROM (SELECT datname::text FROM pg_database UNION SELECT rolname::text FROM pg_roles
		UNION SELECT spcname::text FROM pg_tablespace) x(n) WHERE n ~ '[\r\n]'`,
	"slots_lost": `SELECT slot_name::text FROM pg_replication_slots s WHERE slot_type = 'logical' AND to_jsonb(s)->>'wal_status' = 'lost'`,
	"custom_output_plugins": `SELECT slot_name || ' (' || plugin || ')' FROM pg_replication_slots WHERE slot_type = 'logical' AND NOT temporary
		AND plugin NOT IN ('pgoutput', 'test_decoding')`,
	// The setting arrived in 18.6, 17.11, 16.15, 15.19 and 14.24. Without it there is nothing to refuse.
	// Reading it needs pg_read_all_settings.
	"refused_output_plugins": `SELECT slot_name || ' (' || plugin || ')' FROM pg_replication_slots,
		(SELECT CASE WHEN pg_has_role('pg_read_all_settings', 'MEMBER') THEN current_setting('output_plugin_libraries', true) END) l(list)
		WHERE slot_type = 'logical' AND NOT temporary AND list IS NOT NULL
		AND plugin <> ALL (SELECT btrim(x, ' "') FROM unnest(string_to_array(list, ',')) x)`,
	"patroni_logical_slots": `SELECT slot_name::text FROM pg_replication_slots s WHERE slot_type = 'logical' AND NOT temporary
		AND coalesce(to_jsonb(s)->>'failover', 'false') <> 'true'
		AND EXISTS (SELECT FROM pg_stat_activity WHERE application_name ~* '^patroni')`,
	"physical_slots": `SELECT slot_name::text FROM pg_replication_slots WHERE slot_type = 'physical' AND NOT temporary`,
	"subscriptions":  `SELECT s.subname || ' in ' || d.datname FROM pg_subscription s JOIN pg_database d ON d.oid = s.subdbid`,
	"subscriptions_no_origin": `SELECT s.subname || ' in ' || d.datname FROM pg_subscription s JOIN pg_database d ON d.oid = s.subdbid
		WHERE NOT EXISTS (SELECT FROM pg_replication_origin o WHERE o.roname = 'pg_' || s.oid)`,
	"origins":          `SELECT roname::text FROM pg_replication_origin WHERE roname !~ '^pg_[0-9]+(_[0-9]+)?(_sync_[0-9]+_[0-9]+)?$'`,
	"patroni":          `SELECT DISTINCT application_name FROM pg_stat_activity WHERE application_name ~* '^patroni'`,
	"cloudnativepg":    `SELECT 'archive_command uses /controller/manager' FROM pg_settings WHERE name = 'archive_command' AND setting LIKE '/controller/manager%'`,
	"pgbackrest":       `SELECT 'archive_command uses pgBackRest' FROM pg_settings WHERE name = 'archive_command' AND setting ~ 'pgbackrest'`,
	"wal_archiving":    `SELECT 'archive_mode is ' || setting FROM pg_settings WHERE name = 'archive_mode' AND setting <> 'off'`,
	"broken_databases": `SELECT datname::text FROM pg_database WHERE datconnlimit = -2`,
	"tablespaces":      `SELECT spcname::text FROM pg_tablespace WHERE spcname NOT IN ('pg_default', 'pg_global')`,
	"pg_partman_bgw":   `SELECT 'pg_partman_bgw is preloaded' FROM pg_settings WHERE name = 'shared_preload_libraries' AND setting LIKE '%pg_partman_bgw%'`,
	"install_user":     `SELECT rolname::text FROM pg_roles WHERE oid = 10 AND rolname <> 'postgres'`,
	"build_sizes": `SELECT name || ' = ' || setting FROM pg_settings WHERE (name = 'block_size' AND setting <> '8192')
		OR (name = 'wal_block_size' AND setting <> '8192') OR (name = 'wal_segment_size' AND setting <> '16777216')`,
	"mule_databases": `SELECT datname::text FROM pg_database WHERE pg_encoding_to_char(encoding) = 'MULE_INTERNAL'`,
	"alter_system":   `SELECT name FROM pg_settings WHERE sourcefile LIKE '%postgresql.auto.conf'`,
}

// PartOf marks an object that belongs to an extension, so nobody is told to change it by hand.
const PartOf = ", part of the extension "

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
SELECT format('%I.%I.%I', n.nspname, c.relname, a.attname) || coalesce((SELECT '` + PartOf + `' || x.extname FROM pg_depend d
	JOIN pg_extension x ON x.oid = d.refobjid WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
	AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e' LIMIT 1), '')
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid
WHERE NOT a.attisdropped AND a.atttypid IN (SELECT oid FROM oids) AND c.relkind IN ('r', 'm', 'i')
AND n.nspname !~ '^pg_(toast_)?temp_' AND n.nspname NOT IN ('pg_catalog', 'information_schema')`
}

// parallel is how many databases of one cluster are read at once.
const parallel = 4

// forks are databases that speak PostgreSQL's protocol but have their own releases and
// fixes, so comparing them with PostgreSQL's would be wrong.
var forks = []string{"CockroachDB", "Redshift", "Greenplum", "YB-", "Materialize", "EnterpriseDB Advanced Server", "openGauss", "GaussDB"}

const about = `SELECT current_setting('server_version_num')::int, version(), current_setting('data_checksums') = 'on',
	pg_is_in_recovery(), NOT pg_has_role('pg_monitor', 'MEMBER'),
	coalesce((SELECT CASE
		WHEN name ~ '^(alloydb|google_columnar_engine)' THEN 'Google AlloyDB'
		WHEN name LIKE 'neon.%' THEN 'Neon'
		WHEN name LIKE 'supautils.%' THEN 'Supabase'
		WHEN name LIKE 'rds.%' THEN CASE WHEN EXISTS (SELECT FROM pg_proc WHERE proname = 'aurora_version') THEN 'Amazon Aurora' ELSE 'Amazon RDS' END
		WHEN name LIKE 'cloudsql.%' THEN 'Google Cloud SQL'
		WHEN name LIKE 'azure.%' THEN 'Azure Database' END AS m
		FROM pg_settings WHERE name ~ '^(alloydb|google_columnar_engine|neon|supautils|rds|cloudsql|azure)\.' ORDER BY m LIMIT 1), ''),
	ARRAY(SELECT btrim(x, ' "') FROM pg_settings, unnest(string_to_array(setting, ',')) x WHERE name = 'shared_preload_libraries' AND btrim(x, ' "') <> '')`

// Cluster inspects every connectable database reachable with the given DSN.
func Cluster(ctx context.Context, dsn string) (*Snapshot, error) {
	c, err := connect(ctx, dsn, "")
	if err != nil {
		return nil, explain(err)
	}
	defer c.close()
	var num int
	s := &Snapshot{Format: Format, Taken: time.Now().UTC().Format(time.RFC3339), Probes: map[string][]string{}}
	err = c.QueryRowContext(ctx, about).Scan(&num, &s.FullVersion, &s.Checksums, &s.Standby, &s.Limited, &s.Managed, pq.Array(&s.Preload))
	if err != nil && c.begin(ctx) == nil { // a fork may not know these functions, but it knows its name
		_ = c.QueryRowContext(ctx, "SELECT version()").Scan(&s.FullVersion)
	}
	for _, f := range forks {
		if strings.Contains(s.FullVersion, f) {
			return nil, fmt.Errorf("this server is not PostgreSQL but %q; its releases and fixes differ, so pghop cannot judge it", s.FullVersion)
		}
	}
	if err != nil {
		return nil, explain(fmt.Errorf("connect: %w", err))
	}
	if num < 120000 {
		return nil, fmt.Errorf("PostgreSQL 12 or later is required, found %d", num)
	}
	s.Version = fmt.Sprintf("%d.%d", num/10000, num%10000)
	var names []string
	bad := c.batch(ctx, []query{
		{"settings", settings, func(r *sql.Rows) error { return scanStr(r, &s.Settings) }},
		{"databases", `SELECT datname FROM pg_database WHERE datallowconn AND datconnlimit <> -2 AND datname <> 'template1' ORDER BY 1`,
			func(r *sql.Rows) error { return scanStr(r, &names) }},
	})
	if len(bad) > 0 {
		return nil, errors.New(strings.Join(bad, "; "))
	}
	s.Unchecked = c.probes(ctx, clusterProbes, s.Probes)

	// A few databases at a time: quick over a slow network, and still only a handful of connections.
	found, errs := make([]*Database, len(names)), make([]error, len(names))
	unchecked := make([][]string, len(names))
	slot := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			found[i], unchecked[i], errs[i] = database(ctx, dsn, n, num)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("stopped before every database was read: %w", err)
	}
	for i, n := range names {
		if errs[i] != nil {
			s.Skipped = append(s.Skipped, fmt.Sprintf("%s: %v", n, explain(errs[i])))
			continue
		}
		s.Databases = append(s.Databases, *found[i])
		for _, u := range unchecked[i] {
			s.Unchecked = append(s.Unchecked, n+": "+u)
		}
	}
	if len(s.Databases) == 0 {
		return nil, fmt.Errorf("no database could be read: %s", strings.Join(s.Skipped, "; "))
	}
	return s, nil
}

const extensions = `SELECT e.extname, e.extversion, coalesce(a.default_version, ''),
	ARRAY(SELECT r.extname::text FROM pg_depend p JOIN pg_extension r ON r.oid = p.refobjid
		WHERE p.classid = 'pg_extension'::regclass AND p.objid = e.oid
		AND p.refclassid = 'pg_extension'::regclass ORDER BY 1),
	coalesce((SELECT v.requires::text[] FROM pg_available_extension_versions v
		WHERE v.name = e.extname AND v.version = a.default_version), '{}')
	FROM pg_extension e LEFT JOIN pg_available_extensions a ON a.name = e.extname ORDER BY 1`

// datlocprovider exists from PostgreSQL 15; to_jsonb keeps the query valid before that.
const nonLibc = `SELECT coalesce(to_jsonb(d)->>'datlocprovider', 'c') <> 'c' FROM pg_database d WHERE datname = current_database()`

// database reads one database. The strings name checks that failed on their own.
func database(ctx context.Context, dsn, name string, num int) (*Database, []string, error) {
	c, err := connect(ctx, dsn, name)
	if err != nil {
		return nil, nil, err
	}
	defer c.close()
	d := &Database{Name: name, Probes: map[string][]string{}}
	actual, body := "NULL::text", "NULL::text"
	if num >= 150000 {
		actual = "pg_database_collation_actual_version(d.oid)"
	}
	if num >= 140000 {
		body = "pg_get_function_sqlbody(p.oid)"
	}
	probe := func(r *sql.Rows) error { return scanProbes(r, d.Probes) }
	libs := map[[2]string]string{}
	// The first query must work. Without the extension list there is nothing to say.
	bad := c.batch(ctx, []query{
		{"extensions", extensions, func(r *sql.Rows) error {
			var e Extension
			err := r.Scan(&e.Name, &e.Version, &e.Available, pq.Array(&e.Requires), pq.Array(&e.AvailableRequires))
			d.Extensions = append(d.Extensions, e)
			return err
		}},
		{"collations", fmt.Sprintf(collationQuery, actual), func(r *sql.Rows) error {
			var x Collation
			err := r.Scan(&x.Name, &x.Default, &x.Recorded, &x.Actual, pq.Array(&x.Indexes))
			d.Collations = append(d.Collations, x)
			return err
		}},
		{"locale provider", nonLibc, func(r *sql.Rows) error { return r.Scan(&d.NonLibc) }},
		{"index checks", indexQuery(), probe},
		{"library functions", libQuery(), func(r *sql.Rows) error {
			var ext, lib, call string
			err := r.Scan(&ext, &lib, &call)
			libs[[2]string{ext, lib}] = call
			return err
		}},
	})
	for _, b := range bad {
		if strings.HasPrefix(b, "extensions:") {
			return nil, nil, errors.New(b)
		}
	}
	bad = append(bad, c.probes(ctx, objectProbes, d.Probes)...)
	// On its own, because reading a view's definition can wait for a lock.
	bad = append(bad, c.batch(ctx, []query{{"views and functions on system catalogs", fmt.Sprintf(catalogUse, body), func(r *sql.Rows) error {
		var u CatalogUse
		err := r.Scan(&u.Kind, &u.Name, pq.Array(&u.Names))
		d.Catalog = append(d.Catalog, u)
		return err
	}}})...)
	for i := range d.Extensions {
		e := &d.Extensions[i]
		if q := packageHints[e.Name]; q != "" {
			if err := c.QueryRowContext(ctx, q).Scan(&e.Package); err != nil && !errors.Is(err, sql.ErrNoRows) {
				_ = c.begin(ctx)
			}
		}
		for lib := range libFuncs[e.Name] {
			call := libs[[2]string{e.Name, lib}]
			if call == "" {
				continue
			}
			var v sql.NullString
			if err := c.QueryRowContext(ctx, call).Scan(&v); err != nil {
				_ = c.begin(ctx) // a broken library must not stop the scan; the version stays unknown
				continue
			}
			if lib == ownPackage { // "Citus 12.1.18 on x86_64-pc-linux-gnu, ..."
				e.Package = releaseRE.FindString(v.String)
			} else if v.Valid {
				if e.Libs == nil {
					e.Libs = map[string]string{}
				}
				e.Libs[lib] = v.String
			}
		}
	}
	if len(bad) > 0 && c.begin(ctx) != nil { // the server went away, so half a result proves nothing
		return nil, nil, errors.New("connection lost: " + bad[0])
	}
	return d, bad, nil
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
), used AS (
	SELECT coll, array_agg(name ORDER BY name) AS names FROM idx GROUP BY coll
)
SELECT co.name, co.is_default, coalesce(co.recorded, ''),
	coalesce(CASE WHEN co.is_default THEN (SELECT actual FROM db) ELSE pg_collation_actual_version(co.oid) END, ''),
	coalesce(used.names, '{}')
FROM co LEFT JOIN used ON used.coll = co.oid
WHERE co.provider IN ('c', 'i')
AND NOT (co.provider = 'c' AND co.locale ~ '^(C|POSIX)(\.|$)')
AND (co.is_default OR used.names IS NOT NULL)
ORDER BY co.is_default DESC, co.name`

// libFuncs maps an extension to the function that reports each library's version.
var libFuncs = map[string]map[string]string{"postgis": {"geos": "postgis_geos_version"}, "citus": {ownPackage: "citus_version"}}

// ownPackage stands for the extension's own release instead of a library's.
const ownPackage = "package"

// packageHints recognize a release by something that only it and later ones have.
var packageHints = map[string]string{
	"pg_cron": `SELECT '1.6.8+' FROM pg_settings WHERE name = 'cron.match_dom_and_dow'`,
}

var releaseRE = regexp.MustCompile(`[0-9]+(\.[0-9]+)+`)

// libQuery finds those functions. It only accepts one that belongs to the extension, never a lookalike.
func libQuery() string {
	var vals []string
	for ext, fns := range libFuncs {
		for lib, fn := range fns {
			vals = append(vals, fmt.Sprintf("('%s', '%s', '%s')", ext, lib, fn))
		}
	}
	return `SELECT f.ext, f.lib, format('SELECT %I.%I()', n.nspname, p.proname)
		FROM (VALUES ` + strings.Join(vals, ", ") + `) f(ext, lib, fn)
		JOIN pg_extension x ON x.extname = f.ext
		JOIN pg_depend d ON d.classid = 'pg_proc'::regclass AND d.deptype = 'e' AND d.refclassid = 'pg_extension'::regclass AND d.refobjid = x.oid
		JOIN pg_proc p ON p.oid = d.objid AND p.proname = f.fn AND p.pronargs = 0
		JOIN pg_namespace n ON n.oid = p.pronamespace`
}

// conn is one connection inside a read-only transaction.
type conn struct {
	*sql.Conn
	db *sql.DB
}

func (c *conn) close() { _ = c.Close(); _ = c.db.Close() }

var goneLibrary = regexp.MustCompile(`could not access file "\$libdir/([a-z_]+)-([0-9][0-9.]*)"`)

// explain adds what to do when an extension's library was replaced under a running database.
func explain(err error) error {
	m := goneLibrary.FindStringSubmatch(err.Error())
	if m == nil {
		return err
	}
	return fmt.Errorf("%w\nThe package of %[2]s was updated and version %[3]s is gone, so no session in this database works. "+
		"Finish the update with: psql -X -c 'ALTER EXTENSION %[2]s UPDATE'", err, m[1], m[2])
}

func connect(ctx context.Context, dsn, dbname string) (*conn, error) {
	full, err := withSettings(dsn, dbname)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("postgres", full)
	if err != nil {
		return nil, err
	}
	raw, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		if strings.Contains(err.Error(), "startup parameter") {
			err = fmt.Errorf("%w (this looks like PgBouncer; connect to PostgreSQL directly)", err)
		}
		return nil, fmt.Errorf("connect: %w", err)
	}
	c := &conn{raw, db}
	if err := c.begin(ctx); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// begin starts over in a fresh read-only transaction. The settings end with it, so nothing
// leaks into a pooled connection. The fixed search_path keeps functions and operators that a
// database owner planted from running with this role's rights.
func (c *conn) begin(ctx context.Context) error {
	_, err := c.ExecContext(ctx, `ROLLBACK; BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL search_path = pg_catalog;
		SET LOCAL statement_timeout = '30s'; SET LOCAL lock_timeout = '3s'; SET LOCAL DateStyle = ISO; SET LOCAL jit = off`)
	return err
}

type query struct {
	name, sql string
	row       func(*sql.Rows) error
}

// batch sends the queries in one network round trip. If that fails, each unanswered one runs
// alone, so one check the server refuses costs only that check. It returns those that failed.
func (c *conn) batch(ctx context.Context, qs []query) []string {
	done, err := c.send(ctx, qs)
	if err == nil {
		return nil
	}
	var bad []string
	for _, q := range qs[done:] {
		if err := c.begin(ctx); err != nil {
			bad = append(bad, q.name+": "+err.Error())
			continue
		}
		if len(qs)-done > 1 {
			_, err = c.send(ctx, []query{q})
		}
		if err != nil {
			bad = append(bad, q.name+": "+err.Error())
			_ = c.begin(ctx)
		}
	}
	return bad
}

// send returns how many queries were read completely.
func (c *conn) send(ctx context.Context, qs []query) (int, error) {
	texts := make([]string, len(qs))
	for i, q := range qs {
		texts[i] = q.sql
	}
	rows, err := c.QueryContext(ctx, strings.Join(texts, ";\n"))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for i, q := range qs {
		for rows.Next() {
			if err := q.row(rows); err != nil {
				return i, err
			}
		}
		if err := rows.Err(); err != nil {
			return i, err
		}
		if i < len(qs)-1 && !rows.NextResultSet() {
			if err := rows.Err(); err != nil {
				return i + 1, err
			}
			return i + 1, errors.New("the server answered fewer queries than were sent")
		}
	}
	return len(qs), rows.Err()
}

// probes runs named checks as one query, or one by one if that fails.
func (c *conn) probes(ctx context.Context, qs map[string]string, out map[string][]string) []string {
	row := func(r *sql.Rows) error { return scanProbes(r, out) }
	if _, err := c.send(ctx, []query{{"checks", union(qs), row}}); err == nil {
		return nil
	}
	for k := range qs {
		delete(out, k)
	}
	var one []query
	for name, q := range qs {
		one = append(one, query{name, union(map[string]string{name: q}), row})
	}
	sort.Slice(one, func(i, j int) bool { return one[i].name < one[j].name })
	var bad []string
	for _, q := range one {
		if ctx.Err() != nil {
			return append(bad, ctx.Err().Error())
		}
		_ = c.begin(ctx)
		if _, err := c.send(ctx, []query{q}); err != nil {
			delete(out, q.name)
			bad = append(bad, q.name+": "+err.Error())
		}
	}
	_ = c.begin(ctx)
	return bad
}

func scanStr(r *sql.Rows, out *[]string) error {
	var v string
	err := r.Scan(&v)
	*out = append(*out, v)
	return err
}

func scanProbes(r *sql.Rows, out map[string][]string) error {
	var name, object string
	if err := r.Scan(&name, &object); err != nil {
		return err
	}
	out[name] = append(out[name], object)
	return nil
}

func withSettings(dsn, dbname string) (string, error) {
	set := [][2]string{{"application_name", "pghop"}}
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
