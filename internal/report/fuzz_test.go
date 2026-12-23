package report

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/amgraber/pghop/internal/advise"
	"github.com/amgraber/pghop/internal/fleet"
	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/rules"
)

// A snapshot can come from anywhere, so no snapshot may crash pghop.
func FuzzSnapshot(f *testing.F) {
	st, err := rules.Open("")
	if err != nil {
		f.Fatal(err)
	}
	files, err := st.Load(context.Background())
	if err != nil {
		f.Fatal(err)
	}
	set, err := rules.Build(files)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{"format":1,"version":"14.20","preload":["a"],"probes":{"patroni":["x"]},"databases":[{"name":"d","extensions":[
		{"name":"timescaledb","version":"2.17.2"},{"name":"postgis","version":"3.4.2","requires":["postgis"],"libs":{"geos":"3.9"}},{"name":"pgaudit","version":"1.6.2"}],
		"collations":[{"name":"database default","default":true,"recorded":"1","actual":"2","indexes":["i"]}],
		"catalog":[{"kind":"view","name":"v","names":["pg_database.datlastsysoid"]}]}]}`), 18)
	f.Add([]byte(`{"version":"16"}`), 0)
	f.Add([]byte(`{"version":"16.99999999999999999999","databases":[{"extensions":[{"name":"citus","version":"-"}]}]}`), 19)
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, b []byte, target int) {
		var s *inspect.Snapshot
		if json.Unmarshal(b, &s) != nil || s == nil {
			return
		}
		r, err := advise.Analyze(s, set, target, now)
		if err != nil {
			return
		}
		p := fleet.DefaultPolicy()
		p.Apply(r, "c", now)
		if err := Text(io.Discard, r, true); err != nil {
			t.Fatal(err)
		}
		res := &fleet.Result{Policy: p, Clusters: []fleet.Cluster{{Name: "c", Report: r}}}
		for _, w := range []func() error{func() error { return FleetText(io.Discard, res) }, func() error { return Prometheus(io.Discard, res) }, func() error { return Evidence(io.Discard, res, now) }} {
			if err := w(); err != nil {
				t.Fatal(err)
			}
		}
	})
}
