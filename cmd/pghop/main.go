// Command pghop checks a PostgreSQL cluster and suggests an upgrade path.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/amgraber/pghop/internal/advise"
	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/internal/report"
	"github.com/amgraber/pghop/internal/rules"
)

var version = "dev"

const usage = `pghop checks a PostgreSQL cluster and suggests an upgrade path. It only reads.

  pghop check      [--dsn URL] [--target 18] [--all] [--format text|json] [--fail-on high]
  pghop snapshot   [--dsn URL]            save what check needs, to analyze elsewhere
  pghop check      --snapshot FILE        analyze a saved snapshot, no connection
  pghop rules copy --to URL [--from URL]  copy rules between stores
  pghop version

The DSN defaults to DATABASE_URL, then the usual PG* variables.
--rules URL (or PGHOP_RULES) picks the rules store: builtin:, file:./rules, postgres://...
Exit codes: 0 fine, 1 findings at or above --fail-on, 2 error.
`

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	code, err := run(ctx, os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "pghop:", err)
		code = 2
	}
	os.Exit(code)
}

func run(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		fmt.Print(usage)
		return 2, nil
	}
	switch args[0] {
	case "check":
		return check(ctx, args[1:])
	case "snapshot":
		fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
		dsn := fs.String("dsn", os.Getenv("DATABASE_URL"), "connection string")
		if err := fs.Parse(args[1:]); err != nil {
			return 2, err
		}
		s, err := inspect.Cluster(ctx, *dsn)
		if err != nil {
			return 2, err
		}
		return 0, printJSON(s)
	case "rules":
		return 0, copyRules(ctx, args[1:])
	case "version":
		fmt.Println("pghop", version)
		return 0, nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0, nil
	}
	return 2, fmt.Errorf("unknown command %q; try pghop help", args[0])
}

func check(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	dsn := fs.String("dsn", os.Getenv("DATABASE_URL"), "connection string")
	file := fs.String("snapshot", "", "analyze a saved snapshot")
	store := fs.String("rules", os.Getenv("PGHOP_RULES"), "rules store URL")
	target := fs.Int("target", 0, "PostgreSQL major to plan for")
	format := fs.String("format", "text", "text or json")
	all := fs.Bool("all", false, "list every CVE")
	failOn := fs.String("fail-on", "", "exit 1 at this severity or above: low, medium, high, critical")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if *format != "text" && *format != "json" {
		return 2, fmt.Errorf("unknown format %q", *format)
	}
	if *failOn != "" && advise.Rank(*failOn) == 0 {
		return 2, fmt.Errorf("unknown severity %q", *failOn)
	}
	files, err := load(ctx, *store)
	if err != nil {
		return 2, err
	}
	set, err := rules.Build(files)
	if err != nil {
		return 2, err
	}
	var snap *inspect.Snapshot
	if *file != "" {
		b, err := os.ReadFile(*file)
		if err != nil {
			return 2, err
		}
		if err := json.Unmarshal(b, &snap); err != nil {
			return 2, fmt.Errorf("snapshot: %w", err)
		}
	} else if snap, err = inspect.Cluster(ctx, *dsn); err != nil {
		return 2, err
	}
	rep, err := advise.Analyze(snap, set, *target, time.Now())
	if err != nil {
		return 2, err
	}
	if *format == "json" {
		err = printJSON(rep)
	} else {
		err = report.Text(os.Stdout, rep, *all)
	}
	if err != nil {
		return 2, err
	}
	if *failOn != "" {
		for _, f := range rep.Findings {
			if advise.Rank(f.Severity) >= advise.Rank(*failOn) {
				return 1, nil
			}
		}
	}
	return 0, nil
}

func load(ctx context.Context, url string) (map[string][]byte, error) {
	s, err := rules.Open(url)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.Load(ctx)
}

func copyRules(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "copy" {
		return fmt.Errorf("usage: pghop rules copy --to URL [--from URL]")
	}
	fs := flag.NewFlagSet("rules copy", flag.ContinueOnError)
	from := fs.String("from", "builtin:", "source store")
	to := fs.String("to", "", "destination store")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *to == "" {
		return fmt.Errorf("--to is required")
	}
	files, err := load(ctx, *from)
	if err != nil {
		return err
	}
	if _, err := rules.Build(files); err != nil { // never copy rules that do not validate
		return err
	}
	s, err := rules.Open(*to)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Save(ctx, files); err != nil {
		return err
	}
	fmt.Printf("copied %d rules files\n", len(files))
	return nil
}

func printJSON(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
