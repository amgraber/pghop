package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/amgraber/pghop/internal/advise"
	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/rules"
)

// Target is one cluster to check: a live one, or a snapshot taken elsewhere.
type Target struct {
	Name     string `yaml:"name"`
	DSN      string `yaml:"dsn"`
	Snapshot string `yaml:"snapshot"`
	Major    int    `yaml:"target"` // major to plan for; 0 lets pghop choose
}

// Result is a whole run.
type Result struct {
	Format    int       `json:"format"`
	Tool      string    `json:"tool"`
	Generated string    `json:"generated"`
	RulesHash string    `json:"rules_sha256"`
	RulesAsOf string    `json:"rules_as_of"`
	Policy    *Policy   `json:"policy"`
	Clusters  []Cluster `json:"clusters"`
}

// Cluster is one result. Error is set when it could not be checked.
type Cluster struct {
	Name   string         `json:"name"`
	Error  string         `json:"error,omitempty"`
	Report *advise.Report `json:"report,omitempty"`
}

// LoadTargets reads a fleet file. ${NAME} in a dsn is taken from the environment.
func LoadTargets(path string) ([]Target, error) {
	var f struct {
		Clusters []Target `yaml:"clusters"`
	}
	if err := readYAML(path, &f); err != nil {
		return nil, err
	}
	if len(f.Clusters) == 0 {
		return nil, fmt.Errorf("%s lists no clusters", path)
	}
	seen := map[string]bool{}
	for i := range f.Clusters {
		t := &f.Clusters[i]
		if t.Name == "" || (t.DSN == "") == (t.Snapshot == "") {
			return nil, fmt.Errorf("%s: cluster %d needs a name and either dsn or snapshot", path, i+1)
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("%s: %s is listed twice", path, t.Name)
		}
		seen[t.Name] = true
		if t.Snapshot != "" && !filepath.IsAbs(t.Snapshot) {
			t.Snapshot = filepath.Join(filepath.Dir(path), t.Snapshot)
		}
	}
	return f.Clusters, nil
}

// ReadSnapshot loads a saved snapshot.
func ReadSnapshot(path string) (*inspect.Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s *inspect.Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	if s == nil || s.Version == "" {
		return nil, fmt.Errorf("%s is not a pghop snapshot", path)
	}
	if s.Format > inspect.Format {
		return nil, fmt.Errorf("%s was made by a newer pghop; update this one", path)
	}
	return s, nil
}

// Timeout is how long one cluster may take.
const Timeout = 5 * time.Minute

// Run checks every target, parallel at a time. One that fails does not stop the others.
func Run(ctx context.Context, ts []Target, set *rules.Set, p *Policy, parallel int, now time.Time) []Cluster {
	out := make([]Cluster, len(ts))
	slot := make(chan struct{}, max(parallel, 1))
	var wg sync.WaitGroup
	for i, t := range ts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			out[i].Name = t.Name
			r, err := one(ctx, t, set, now)
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			p.Apply(r, t.Name, now)
			out[i].Report = r
		}()
	}
	wg.Wait()
	return out
}

func one(ctx context.Context, t Target, set *rules.Set, now time.Time) (*advise.Report, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	var s *inspect.Snapshot
	var err error
	if t.Snapshot != "" {
		s, err = ReadSnapshot(t.Snapshot)
	} else {
		var dsn string
		if dsn, err = expand(t.DSN); err == nil {
			s, err = inspect.Cluster(ctx, dsn)
		}
	}
	if err != nil {
		return nil, err
	}
	return advise.Analyze(s, set, t.Major, now)
}
