// Package inspect reads what pghop needs from a live cluster, read-only.
package inspect

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"

	_ "github.com/lib/pq" // PostgreSQL driver
)

// Snapshot is everything the analysis uses. It holds no table data, only
// versions, extension names and index names.
type Snapshot struct {
	Version     string     `json:"version"`      // "16.16"
	FullVersion string     `json:"full_version"` // version()
	Checksums   bool       `json:"checksums"`
	Managed     string     `json:"managed,omitempty"`
	Databases   []Database `json:"databases"`
	Skipped     []string   `json:"skipped,omitempty"` // databases that could not be read
}

// Database holds one database's extensions and probe hits.
type Database struct {
	Name       string              `json:"name"`
	NonLibc    bool                `json:"non_libc,omitempty"`
	Extensions []Extension         `json:"extensions"`
	Probes     map[string][]string `json:"probes,omitempty"` // probe name to index names
}

// Extension is one installed extension.
type Extension struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Available string `json:"available,omitempty"` // default version of the files on the server
}

const indexes = `
SELECT DISTINCT format('%I.%I', n.nspname, c.relname)
FROM pg_index i
JOIN pg_class c ON c.oid = i.indexrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_am am ON am.oid = c.relam
CROSS JOIN LATERAL unnest(i.indclass::oid[]) WITH ORDINALITY k(opc, pos)
JOIN pg_opclass o ON o.oid = k.opc
JOIN pg_attribute a ON a.attrelid = i.indexrelid AND a.attnum = k.pos
WHERE n.nspname NOT IN ('pg_catalog', 'pg_toast', 'information_schema') AND `

const textIndex = `(o.opcname IN ('gin_trgm_ops', 'gist_trgm_ops', 'tsvector_ops')
	OR pg_get_indexdef(i.indexrelid) ~* 'to_tsvector')`

// Probe names must match rules.Probes.
var probes = map[string]string{
	"gin":                 `am.amname = 'gin'`,
	"gist_trgm":           `o.opcname = 'gist_trgm_ops'`,
	"btree_bpchar":        `am.amname = 'btree' AND a.atttypid = 'bpchar'::regtype AND a.atttypmod = -1`,
	"btree_gist_inet":     `am.amname = 'gist' AND o.opcname IN ('gist_inet_ops', 'gist_cidr_ops')`,
	"text_index":          textIndex,
	"fuzzystrmatch_index": `pg_get_indexdef(i.indexrelid) ~* '(metaphone|soundex|difference)\('`,
	"hnsw":                `am.amname = 'hnsw'`,
	"geography":           `o.opcname ~ 'geography'`,
}

// Cluster inspects every connectable database reachable with the given DSN.
func Cluster(ctx context.Context, dsn string) (*Snapshot, error) {
	db, err := open(dsn, "")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var num int
	var checksums string
	s := &Snapshot{}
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
	names, err := strs(ctx, db, `SELECT datname FROM pg_database WHERE datallowconn AND datname <> 'template1' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		d, err := database(ctx, dsn, n)
		if err != nil {
			s.Skipped = append(s.Skipped, fmt.Sprintf("%s: %v", n, err))
			continue
		}
		s.Databases = append(s.Databases, *d)
	}
	if len(s.Databases) == 0 {
		return nil, fmt.Errorf("no database could be read: %s", strings.Join(s.Skipped, "; "))
	}
	return s, nil
}

func database(ctx context.Context, dsn, name string) (*Database, error) {
	db, err := open(dsn, name)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	d := &Database{Name: name, Probes: map[string][]string{}}
	rows, err := db.QueryContext(ctx, `SELECT e.extname, e.extversion, coalesce(a.default_version, '')
		FROM pg_extension e LEFT JOIN pg_available_extensions a ON a.name = e.extname ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e Extension
		if err := rows.Scan(&e.Name, &e.Version, &e.Available); err != nil {
			return nil, err
		}
		d.Extensions = append(d.Extensions, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// datlocprovider exists from PostgreSQL 15; to_jsonb keeps the query valid before that.
	if err := db.QueryRowContext(ctx, `SELECT coalesce(to_jsonb(d)->>'datlocprovider', 'c') <> 'c'
		FROM pg_database d WHERE datname = current_database()`).Scan(&d.NonLibc); err != nil {
		return nil, err
	}
	for p, where := range probes {
		hits, err := strs(ctx, db, indexes+where+` ORDER BY 1`)
		if err != nil {
			return nil, fmt.Errorf("probe %s: %w", p, err)
		}
		if len(hits) > 0 {
			d.Probes[p] = hits
		}
	}
	return d, nil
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
