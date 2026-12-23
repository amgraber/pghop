package rules

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lib/pq"
)

// Store is where rules live. To support another database, implement Store (or
// reuse sqlStore with its driver and dialect) and call Register from an init function.
type Store interface {
	Load(ctx context.Context) (map[string][]byte, error)
	Save(ctx context.Context, files map[string][]byte) error
	Close() error
}

// Opener opens a store from its URL.
type Opener func(url string) (Store, error)

var openers = map[string]Opener{}

// Register adds a store for a URL scheme.
func Register(scheme string, o Opener) { openers[scheme] = o }

// Open picks a store by URL scheme. An empty URL means the rules built into the binary.
func Open(url string) (Store, error) {
	if url == "" {
		url = "builtin:"
	}
	scheme, _, ok := strings.Cut(url, ":")
	if !ok {
		return nil, fmt.Errorf("rules store must be a URL, such as file:./rules or postgres://host/db")
	}
	o, ok := openers[scheme]
	if !ok {
		var known []string
		for k := range openers {
			known = append(known, k)
		}
		sort.Strings(known)
		return nil, fmt.Errorf("no rules store for %q (available: %s)", scheme, strings.Join(known, ", "))
	}
	return o(url)
}

// Redact removes the password from a store URL so it can be printed.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "the given store"
	}
	return u.Redacted()
}

func init() {
	Register("builtin", func(string) (Store, error) { return builtin{}, nil })
	Register("file", func(u string) (Store, error) {
		return dir(strings.TrimPrefix(strings.TrimPrefix(u, "file:"), "//")), nil
	})
	pg := func(u string) (Store, error) {
		db, err := sql.Open("postgres", u)
		if err != nil {
			return nil, err
		}
		return &sqlStore{db: db, d: postgresDialect}, nil
	}
	Register("postgres", pg)
	Register("postgresql", pg)
	Register("https", openFeed)
	Register("http", openFeed)
	Register("feed", func(string) (Store, error) { return openFeed(FeedURL) })
}

//go:embed data/*.yaml
var embedded embed.FS

type builtin struct{}

func (builtin) Load(context.Context) (map[string][]byte, error) {
	es, err := embedded.ReadDir("data")
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range es {
		b, err := embedded.ReadFile("data/" + e.Name())
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(e.Name(), ".yaml")] = b
	}
	return out, nil
}
func (builtin) Save(context.Context, map[string][]byte) error {
	return fmt.Errorf("built-in rules are read-only")
}
func (builtin) Close() error { return nil }

type dir string

func (d dir) Load(context.Context) (map[string][]byte, error) {
	paths, err := filepath.Glob(filepath.Join(string(d), "*.yaml"))
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(filepath.Base(p), ".yaml")] = b
	}
	return out, nil
}

func (d dir) Save(_ context.Context, files map[string][]byte) error {
	if err := os.MkdirAll(string(d), 0o755); err != nil {
		return err
	}
	for name, b := range files {
		path := filepath.Join(string(d), filepath.Base(name)+".yaml")
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil { // a crash never leaves half a file
			return err
		}
	}
	return nil
}
func (dir) Close() error { return nil }

// dialect is everything that differs between SQL databases for this one table.
type dialect struct {
	create, upsert string
	missing        func(error) bool
}

var postgresDialect = dialect{
	create: `CREATE TABLE IF NOT EXISTS pghop_rules (
		product text PRIMARY KEY, body text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`,
	upsert: `INSERT INTO pghop_rules (product, body) VALUES ($1, $2)
		ON CONFLICT (product) DO UPDATE SET body = excluded.body, updated_at = now()`,
	missing: func(err error) bool {
		var e *pq.Error
		return errors.As(err, &e) && e.Code == "42P01"
	},
}

type sqlStore struct {
	db *sql.DB
	d  dialect
}

func (s *sqlStore) Load(ctx context.Context) (map[string][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product, body FROM pghop_rules`)
	if err != nil {
		if s.d.missing(err) {
			return nil, fmt.Errorf("rules store is empty; fill it with: pghop rules copy --to <url>")
		}
		return nil, err
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var name, body string
		if err := rows.Scan(&name, &body); err != nil {
			return nil, err
		}
		out[name] = []byte(body)
	}
	return out, rows.Err()
}

func (s *sqlStore) Save(ctx context.Context, files map[string][]byte) error {
	if _, err := s.db.ExecContext(ctx, s.d.create); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for name, b := range files {
		if _, err := tx.ExecContext(ctx, s.d.upsert, name, string(b)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *sqlStore) Close() error { return s.db.Close() }
