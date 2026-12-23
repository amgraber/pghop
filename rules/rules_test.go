package rules

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const ok = "product: x\nextension: x\nas_of: 2026-01-01\nlines: [{line: '1.0', latest: '1.0.0', pg: [15, 18]}]\n"

func TestParseRejectsBadRules(t *testing.T) {
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"typo in field":  ok + "bugz: []\n",
		"no source":      ok + "bugs: [{id: A, title: t, fixed: ['1.0.0']}]\n",
		"sql in version": ok + "bugs: [{id: A, title: t, fixed: [\"1.0'; DROP TABLE x\"], source: s}]\n",
		"no pg range":    strings.Replace(ok, ", pg: [15, 18]", "", 1),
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

func TestLintCatchesUnknownProbe(t *testing.T) {
	d, err := Parse([]byte(ok + "bugs: [{id: A, title: t, fixed: ['1.0.0'], source: s, probe: 'nope'}]\n"))
	if err != nil {
		t.Fatal("an older pghop must still read newer rules:", err)
	}
	if len(d.Lint()) != 1 {
		t.Errorf("got %v", d.Lint())
	}
}

func TestBuiltInRulesAreCleanAndFormatted(t *testing.T) {
	files, _ := builtin{}.Load(context.Background())
	for name, body := range files {
		d, err := Parse(body)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range d.Lint() {
			t.Error(e)
		}
		again, err := Parse(Format(d))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(d, again) {
			t.Errorf("%s changes when formatted", name)
		}
		if string(Format(d)) != string(body) {
			t.Errorf("%s is not in the standard layout", name)
		}
	}
}

func signed(t *testing.T) (body []byte, sig, pub string) {
	t.Helper()
	p, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := builtin{}.Load(context.Background())
	files["_queue"] = []byte("private")
	if body, sig, err = Sign(files, time.Now(), k); err != nil {
		t.Fatal(err)
	}
	return body, sig, base64.StdEncoding.EncodeToString(p)
}

func TestFeed(t *testing.T) {
	body, sig, pub := signed(t)
	if strings.Contains(string(body), "private") {
		t.Error("the review queue must never be published")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sig") {
			_, _ = w.Write([]byte(sig + "\n"))
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	load := func() error {
		s, err := Open(srv.URL + "/rules.json")
		if err != nil {
			return err
		}
		files, err := s.Load(context.Background())
		if err != nil {
			return err
		}
		_, err = Build(files)
		return err
	}
	t.Setenv("PGHOP_RULES_KEY", pub)
	if err := load(); err != nil {
		t.Error(err)
	}
	body = []byte(strings.Replace(string(body), "18.7", "18.6", 1))
	if err := load(); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("a changed bundle must be refused, got %v", err)
	}
	if _, err := Open("http://example.com/rules.json"); err == nil {
		t.Error("plain http must be refused")
	}
}
