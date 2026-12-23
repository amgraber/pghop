package rules

import (
	"context"
	"os"
	"strings"
	"testing"
)

const ok = "product: x\nextension: x\nas_of: 2026-01-01\nlines: [{line: '1.0', latest: '1.0.0', pg: [15, 18]}]\n"

func TestParseRejectsBadRules(t *testing.T) {
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"typo in field": ok + "bugz: []\n",
		"no source":     ok + "bugs: [{id: A, title: t, fixed: ['1.0.0']}]\n",
		"unknown probe": ok + "bugs: [{id: A, title: t, fixed: ['1.0.0'], source: s, probe: 'DROP TABLE'}]\n",
		"no pg range":   strings.Replace(ok, ", pg: [15, 18]", "", 1),
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func roundTrip(t *testing.T, url string) {
	t.Helper()
	ctx := context.Background()
	files, _ := builtin{}.Load(ctx)
	s, err := Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < 2; i++ { // saving twice must replace, not fail
		if err := s.Save(ctx, files); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(files) || string(got["pgvector"]) != string(files["pgvector"]) {
		t.Error("rules changed in the round trip")
	}
}

func TestFileStore(t *testing.T) { roundTrip(t, "file:"+t.TempDir()) }

func TestPostgresStore(t *testing.T) {
	url := os.Getenv("PGHOP_TEST_DSN")
	if url == "" {
		t.Skip("PGHOP_TEST_DSN is not set")
	}
	roundTrip(t, url)
}

func TestUnknownStoreNamesTheOptions(t *testing.T) {
	if _, err := Open("mysql://x"); err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Errorf("got %v", err)
	}
}
