package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestExitCodes(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := file("old", `{"format":1,"version":"16.4","checksums":true,"databases":[{"name":"app","extensions":[]}]}`)
	now := file("now", `{"format":1,"version":"18.7","checksums":true,"databases":[{"name":"app","extensions":[]}]}`)
	for _, c := range []struct {
		args []string
		code int
		bad  bool
	}{
		{[]string{"check", "--snapshot", old}, 0, false},
		{[]string{"check", "--snapshot", old, "--fail-on", "high"}, 1, false},
		{[]string{"check", "--snapshot", now, "--fail-on", "low", "--target", "18"}, 0, false},
		{[]string{"check", "--snapshot", old, "--target", "15"}, 2, true},
		{[]string{"check", "--snapshot", old, "--fail-on", "hihg"}, 2, true},
		{[]string{"check", "--snapshot", old, "target", "18"}, 2, true},
		{[]string{"check", "--snapshot", file("x", `{}`)}, 2, true},
		{[]string{"check", "--snapshot", file("n", `{"format":9,"version":"18.7"}`)}, 2, true},
		{[]string{"nonsense"}, 2, true},
	} {
		code, err := run(context.Background(), c.args)
		if code != c.code || (err != nil) != c.bad {
			t.Errorf("%v: got %d, %v", c.args, code, err)
		}
	}
}
