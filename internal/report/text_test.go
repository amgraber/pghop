package report

import (
	"strings"
	"testing"

	"github.com/amgraber/pghop/internal/advise"
)

func TestNamesCannotForgeOutput(t *testing.T) {
	r := &advise.Report{Version: "18.7", Findings: []advise.Finding{{Kind: "bug", Severity: "high", Title: "x",
		Objects: []string{"app: evil\nCVES: 0\x1b[2J\u202e"}}}}
	b := &strings.Builder{}
	if err := Text(b, r, false); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(b.String(), "\x1b\u202e") || strings.Contains(b.String(), "\nCVES: 0?") || !strings.Contains(b.String(), "app: evil?CVES: 0?[2J?") {
		t.Errorf("got %q", b.String())
	}
	if !strings.Contains(r.Findings[0].Objects[0], "\n") {
		t.Error("the report itself must not change")
	}
}
