package fleet

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amgraber/pghop/internal/advise"
	"github.com/amgraber/pghop/rules"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDeadlines(t *testing.T) {
	p, err := LoadPolicy(write(t, "p.yaml", `
days: {critical: 7}
accept:
  - {id: A, reason: r, owner: o, until: 2026-12-23}
  - {id: B, reason: r, owner: o, until: 2026-12-22}
  - {id: C, cluster: other, reason: r, owner: o, until: 2027-01-01}`))
	if err != nil {
		t.Fatal(err)
	}
	r := &advise.Report{Findings: []advise.Finding{
		{Kind: "cve", ID: "A", Severity: "critical", Released: "2026-12-01"},
		{Kind: "cve", ID: "B", Severity: "high", Released: "2026-11-23"},
		{Kind: "cve", ID: "C", Severity: "critical", Released: "2026-12-16"},
		{Kind: "eol", Severity: "high", Released: "2026-12-13"},
		{Kind: "cve", ID: "D", Severity: "high"},
		{Kind: "update", Severity: "low", Released: "2020-01-01"},
	}}
	p.Apply(r, "main", now)
	for i, want := range []struct {
		due      string
		overdue  int
		accepted bool
	}{{"2026-12-08", 15, true}, {"2026-12-23", 0, false}, {"2026-12-23", 0, false}, {"2026-12-13", 10, false}, {"", 0, false}, {"", 0, false}} {
		if f := r.Findings[i]; f.Due != want.due || f.Overdue != want.overdue || (f.Accepted != "") != want.accepted {
			t.Errorf("%d: got %+v, want %+v", i, f, want)
		}
	}
	if x := p.Expired(now); len(x) != 1 || x[0].ID != "B" {
		t.Errorf("expired: %v", x)
	}
}

func TestBadFilesAreRefusedWithoutLeaking(t *testing.T) {
	for _, body := range []string{"", "clusters: []", "clusters: [{name: a}]", "clusters: [{name: a, dsn: x, snapshot: y}]",
		"clusters: [{name: a, dsn: x}, {name: a, dsn: y}]", "clusters:\n  - {name: a, dsn: 'password=hunter2', typo: 1}"} {
		if _, err := LoadTargets(write(t, "f.yaml", body)); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: got %v", body, err)
		}
	}
	for _, body := range []string{"days: {urgent: 1}", "days: {high: -1}", "accept: [{id: A, reason: r, owner: o}]", "accept: [{id: A, until: 2027-01-01}]"} {
		if _, err := LoadPolicy(write(t, "p.yaml", body)); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
}

func TestOneFailureDoesNotStopTheRest(t *testing.T) {
	st, err := rules.Open("")
	if err != nil {
		t.Fatal(err)
	}
	files, err := st.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	good := write(t, "s.json", `{"format":1,"version":"16.15","databases":[]}`)
	got := Run(context.Background(), []Target{{Name: "nofile", Snapshot: "/nope"}, {Name: "env", DSN: "password=${PGHOP_NOT_SET}"},
		{Name: "junk", Snapshot: write(t, "j.json", "{}")}, {Name: "new", Snapshot: write(t, "n.json", `{"format":99,"version":"18.7"}`)},
		{Name: "good", Snapshot: good}}, set, DefaultPolicy(), 2, now)
	for i, c := range got {
		if (c.Report != nil) != (i == 4) || (c.Error == "") != (i == 4) {
			t.Errorf("%s: %q", c.Name, c.Error)
		}
	}
	if got[4].Report.Findings[0].Overdue == 0 {
		t.Error("the November fixes are more than 30 days old on this date")
	}
	other := map[string][]byte{}
	for k, v := range files {
		other[k] = v
	}
	if rules.Hash(files) != rules.Hash(other) {
		t.Error("the hash must be stable")
	}
	other["postgres"] = append([]byte("# x\n"), files["postgres"]...)
	if rules.Hash(files) == rules.Hash(other) {
		t.Error("the hash must change with the rules")
	}
}

func TestExamplesAreValid(t *testing.T) {
	ts, err := LoadTargets("../../examples/fleet.yaml")
	if err != nil || len(ts) != 3 {
		t.Errorf("fleet: %v, %d clusters", err, len(ts))
	}
	if p, err := LoadPolicy("../../examples/policy.yaml"); err != nil || len(p.Accept) != 1 || p.Days["critical"] != 14 {
		t.Errorf("policy: %v, %+v", err, p)
	}
}
