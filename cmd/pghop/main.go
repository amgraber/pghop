// Command pghop checks a PostgreSQL cluster and suggests an upgrade path.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/amgraber/pghop/internal/advise"
	"github.com/amgraber/pghop/internal/fleet"
	"github.com/amgraber/pghop/internal/inspect"
	"github.com/amgraber/pghop/internal/report"
	"github.com/amgraber/pghop/rules"
)

// version is set by the release build.
var version = "dev"

func buildVersion() string {
	if version != "dev" {
		return version
	}
	if b, ok := debug.ReadBuildInfo(); ok && b.Main.Version != "" && b.Main.Version != "(devel)" {
		return b.Main.Version // installed with go install
	}
	return version
}

const usage = `pghop shows which releases of your PostgreSQL extensions work together, and how to
upgrade them and PostgreSQL in the right order. It only reads.

  pghop check      [--dsn URL] [--target 18] [--all] [--format text|json] [--fail-on high]
  pghop together   --pg 16 postgis@3.4.2 timescaledb@2.17.2 pgvector   the same question without a database
  pghop snapshot   [--dsn URL]            save what check needs, to analyze elsewhere
  pghop check      --snapshot FILE        analyze a saved snapshot, no connection
  pghop rules copy --to URL [--from URL]  copy rules between stores
  pghop check      --fleet FILE [--format text|json|markdown|prometheus]   check many clusters
  pghop version

The DSN defaults to DATABASE_URL, then the usual PG* variables.
--rules URL (or PGHOP_RULES) picks the rules: builtin: (default), file:./rules,
postgres://... or a signed https://.../rules.json
--policy FILE sets patch deadlines and accepted risks. --format markdown writes an audit report.
Exit codes: 0 fine, 1 findings at or above --fail-on or past a deadline with --fail-overdue,
2 error, or a gate that could not check everything.

All options: https://github.com/amgraber/pghop/blob/main/docs/commands.md
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
	case "together":
		return 0, together(ctx, args[1:])
	case "snapshot":
		fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
		dsn := fs.String("dsn", os.Getenv("DATABASE_URL"), "connection string")
		if err := parse(fs, args[1:]); err != nil {
			return 2, err
		}
		ctx, cancel := context.WithTimeout(ctx, fleet.Timeout)
		defer cancel()
		s, err := inspect.Cluster(ctx, *dsn)
		if err != nil {
			return 2, err
		}
		for _, x := range append(s.Skipped, s.Unchecked...) {
			fmt.Fprintln(os.Stderr, "pghop: not read:", x)
		}
		return 0, printJSON(s)
	case "rules":
		return 0, copyRules(ctx, args[1:])
	case "version", "--version":
		fmt.Println("pghop", buildVersion())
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
	format := fs.String("format", "text", "text, json, markdown or prometheus")
	many := fs.String("fleet", "", "file that lists clusters")
	policyFile := fs.String("policy", "", "file with deadlines and accepted risks")
	parallel := fs.Int("parallel", 8, "clusters to check at once")
	failOverdue := fs.Bool("fail-overdue", false, "exit 1 when a finding is past its deadline")
	all := fs.Bool("all", false, "list every CVE")
	failOn := fs.String("fail-on", "", "exit 1 at this severity or above: low, medium, high, critical")
	if err := parse(fs, args); err != nil {
		return 2, err
	}
	if !slices.Contains([]string{"text", "json", "markdown", "prometheus"}, *format) {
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
	policy, err := fleet.LoadPolicy(*policyFile)
	if err != nil {
		return 2, err
	}
	targets := []fleet.Target{{DSN: *dsn, Snapshot: *file, Major: *target}}
	if *many != "" {
		if *file != "" || *target != 0 || *all {
			return 2, fmt.Errorf("--fleet cannot be combined with --snapshot, --target or --all; set target per cluster in the file")
		}
		if targets, err = fleet.LoadTargets(*many); err != nil {
			return 2, err
		}
	}
	now := time.Now()
	res := &fleet.Result{Format: 1, Tool: buildVersion(), Generated: now.UTC().Format(time.RFC3339), RulesHash: rules.Hash(files),
		RulesAsOf: set.Postgres.AsOf, Policy: policy, Clusters: fleet.Run(ctx, targets, set, policy, *parallel, now)}
	if *many == "" {
		c := &res.Clusters[0]
		if c.Report == nil {
			return 2, errors.New(c.Error)
		}
		c.Name = "cluster"
	}
	switch {
	case *format == "markdown":
		err = report.Evidence(os.Stdout, res, now)
	case *format == "prometheus":
		err = report.Prometheus(os.Stdout, res)
	case *format == "json" && *many != "":
		err = printJSON(res)
	case *format == "json":
		err = printJSON(res.Clusters[0].Report)
	case *many != "":
		err = report.FleetText(os.Stdout, res)
	default:
		err = report.Text(os.Stdout, res.Clusters[0].Report, *all)
	}
	if err != nil {
		return 2, err
	}
	code := 0
	for _, c := range res.Clusters {
		if c.Report == nil {
			return 2, fmt.Errorf("%s could not be checked", c.Name) // an unchecked cluster is never a pass
		}
		if len(c.Report.Missing) > 0 && (*failOn != "" || *failOverdue) {
			return 2, fmt.Errorf("%s was only partly checked, which is not a pass: %s", c.Name, strings.Join(c.Report.Missing, "; "))
		}
		for _, f := range c.Report.Findings {
			if f.Accepted != "" {
				continue
			}
			if (*failOn != "" && advise.Rank(f.Severity) >= advise.Rank(*failOn)) || (*failOverdue && f.Overdue > 0) {
				code = 1
			}
		}
	}
	return code, nil
}

// together answers for a list of extensions instead of a database.
func together(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("together", flag.ContinueOnError)
	pg := fs.Int("pg", 0, "PostgreSQL major you run")
	store := fs.String("rules", os.Getenv("PGHOP_RULES"), "rules store URL")
	format := fs.String("format", "text", "text or json")
	fs.SetOutput(io.Discard)
	var names []string
	for rest := args; len(rest) > 0; { // options may come before, after or between the names
		if err := fs.Parse(rest); err != nil {
			return fmt.Errorf("%w; try pghop help", err)
		}
		if rest = fs.Args(); len(rest) > 0 {
			names, rest = append(names, rest[0]), rest[1:]
		}
	}
	if *pg == 0 || len(names) == 0 {
		return fmt.Errorf("usage: pghop together --pg 16 postgis@3.4.2 timescaledb pgvector")
	}
	if *format != "text" && *format != "json" {
		return fmt.Errorf("unknown format %q", *format)
	}
	files, err := load(ctx, *store)
	if err != nil {
		return err
	}
	set, err := rules.Build(files)
	if err != nil {
		return err
	}
	t, findings, err := advise.Combine(set, *pg, names)
	if err != nil {
		return err
	}
	if *format == "json" {
		return printJSON(struct {
			Together *advise.Together `json:"together"`
			Findings []advise.Finding `json:"findings"`
		}{t, findings})
	}
	return report.Combination(os.Stdout, *pg, t, findings)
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
	if err := parse(fs, args[1:]); err != nil {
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
	fmt.Printf("copied rules to %s\n", rules.Redact(*to))
	return nil
}

func printJSON(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// parse rejects stray arguments, which are usually a flag typed without its dash.
func parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w; try pghop help", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; try pghop help", fs.Arg(0))
	}
	return nil
}
