// Package fleet checks many clusters and measures the results against a patch policy.
package fleet

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/amgraber/pghop/internal/advise"
)

// Policy says how fast fixes must be installed and which risks someone has accepted.
type Policy struct {
	// Days a fix may be out before it counts as overdue, by severity.
	Days   map[string]int `yaml:"days" json:"days"`
	Accept []Accepted     `yaml:"accept" json:"accept,omitempty"`
}

// Accepted is a risk that somebody decided to carry for a while.
type Accepted struct {
	ID      string `yaml:"id" json:"id"`
	Cluster string `yaml:"cluster" json:"cluster,omitempty"` // empty means every cluster
	Reason  string `yaml:"reason" json:"reason"`
	Owner   string `yaml:"owner" json:"owner"`
	Until   string `yaml:"until" json:"until"`
}

// DefaultPolicy is used when no file is given. 30 days for the serious ones is what PCI DSS
// asks for critical patches; the others are common practice, not a standard.
func DefaultPolicy() *Policy {
	return &Policy{Days: map[string]int{"critical": 30, "high": 30, "unrated": 30, "medium": 90, "low": 180}}
}

// LoadPolicy reads a policy file. Severities it leaves out keep their default.
func LoadPolicy(path string) (*Policy, error) {
	p := DefaultPolicy()
	if path == "" {
		return p, nil
	}
	var f Policy
	if err := readYAML(path, &f); err != nil {
		return nil, err
	}
	for sev, d := range f.Days {
		if _, ok := p.Days[sev]; !ok || d < 0 {
			return nil, fmt.Errorf("%s: bad entry %q: %d under days", path, sev, d)
		}
		p.Days[sev] = d
	}
	for _, a := range f.Accept {
		if a.ID == "" || a.Reason == "" || a.Owner == "" {
			return nil, fmt.Errorf("%s: an accepted risk needs id, reason and owner", path)
		}
		if _, err := time.Parse(time.DateOnly, a.Until); err != nil {
			return nil, fmt.Errorf("%s: %s needs until: YYYY-MM-DD, so that somebody looks at it again", path, a.ID)
		}
	}
	p.Accept = f.Accept
	return p, nil
}

// Apply marks each finding that has a fix with its deadline, and accepted ones as such.
func (p *Policy) Apply(r *advise.Report, cluster string, now time.Time) {
	today := now.UTC().Format(time.DateOnly)
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Kind != "cve" && f.Kind != "bug" && f.Kind != "eol" {
			continue
		}
		if from, err := time.Parse(time.DateOnly, f.Released); err == nil {
			due := from
			if f.Kind != "eol" {
				due = from.AddDate(0, 0, p.Days[f.Severity])
			}
			f.Due = due.Format(time.DateOnly)
			if f.Due < today {
				f.Overdue = int(now.UTC().Sub(due).Hours() / 24)
			}
		}
		for _, a := range p.Accept {
			if a.ID == f.ID && (a.Cluster == "" || a.Cluster == cluster) && a.Until >= today {
				f.Accepted = fmt.Sprintf("%s (%s, until %s)", a.Reason, a.Owner, a.Until)
			}
		}
	}
}

// Expired lists accepted risks whose date has passed.
func (p *Policy) Expired(now time.Time) []Accepted {
	var out []Accepted
	for _, a := range p.Accept {
		if a.Until < now.UTC().Format(time.DateOnly) {
			out = append(out, a)
		}
	}
	return out
}

var envRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expand(s string) (string, error) {
	var missing []string
	out := envRE.ReplaceAllStringFunc(s, func(m string) string {
		v, ok := os.LookupEnv(m[2 : len(m)-1])
		if !ok {
			missing = append(missing, m)
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("%s is not set", strings.Join(missing, ", "))
	}
	return out, nil
}

func readYAML(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := yaml.NewDecoder(bytes.NewReader(b), yaml.Strict()).Decode(v); err != nil {
		// The error quotes the file, which may hold a password.
		line, _, _ := strings.Cut(err.Error(), "\n")
		return fmt.Errorf("%s: %s", path, line)
	}
	return nil
}
