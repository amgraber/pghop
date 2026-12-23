package rules

import (
	"bytes"
	"testing"
)

// Rules can come from a store somebody else writes to. Parse must refuse or accept, never
// crash, and what it accepts must survive formatting.
func FuzzParse(f *testing.F) {
	entries, err := embedded.ReadDir("data")
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		b, err := embedded.ReadFile("data/" + e.Name())
		if err != nil {
			f.Fatal(err)
		}
		if len(b) < 6000 {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Parse(b)
		if err != nil {
			return
		}
		out := Format(d)
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("formatted rules do not parse: %v\n%s", err, out)
		}
		if !bytes.Equal(Format(again), out) {
			t.Fatal("formatting is not stable")
		}
	})
}

func TestOddScoresAreRefused(t *testing.T) {
	for score, ok := range map[string]bool{"0.04": false, "8.85": false, "-1": false, "10.1": false, ".nan": false, "8.8": true, "10": true, "0.1": true} {
		_, err := Parse([]byte("product: x\nextension: x\nas_of: 2026-01-01\ncves_source: s\nlines: [{line: \"1\", latest: \"1\", pg: [14, 18]}]\ncves:\n  - {id: a, fixed: [\"1\"], title: q, cvss: " + score + "}\n"))
		if (err == nil) != ok {
			t.Errorf("cvss %s: %v", score, err)
		}
	}
}
