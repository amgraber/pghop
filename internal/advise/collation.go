package advise

import (
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/amgraber/pghop/internal/inspect"
)

const collationDocs = "https://www.postgresql.org/docs/current/sql-altercollation.html"

// changed reports whether the library version differs from the one on record.
func changed(c inspect.Collation) bool {
	return c.Recorded != "" && c.Actual != "" && c.Recorded != c.Actual
}

func in(db string, indexes []string) []string {
	var out []string
	for _, i := range indexes {
		out = append(out, db+": "+i)
	}
	return out
}

func collationFindings(s *inspect.Snapshot) []Finding {
	var out []Finding
	for _, d := range s.Databases {
		for _, c := range d.Collations {
			if !changed(c) {
				continue
			}
			f := Finding{Kind: "collation", Product: "PostgreSQL", Severity: "medium", Installed: s.Version,
				Title:  fmt.Sprintf("Text sorting changed in %s (%s): recorded library version %s, now %s", d.Name, c.Name, c.Recorded, c.Actual),
				Action: "No indexes use it, but check range partitions on text columns.", Source: collationDocs}
			if len(c.Indexes) > 0 {
				f.Severity = "high"
				f.Action = "Queries can miss rows and unique indexes can let duplicates in until these indexes are rebuilt. Also check range partitions on text columns."
				f.Objects = in(d.Name, c.Indexes)
			}
			out = append(out, f)
		}
	}
	return out
}

func collationSteps(s *inspect.Snapshot) []Step {
	var out []Step
	for _, d := range s.Databases {
		for _, c := range d.Collations {
			if !changed(c) {
				continue
			}
			refresh := "ALTER COLLATION " + c.Name + " REFRESH VERSION;"
			if c.Default {
				refresh = "ALTER DATABASE " + pq.QuoteIdentifier(d.Name) + " REFRESH COLLATION VERSION;"
			}
			st := Step{Phase: "now", Title: fmt.Sprintf("Accept the new text sorting version in %s (%s)", d.Name, c.Name),
				Commands: []string{refresh}, Source: collationDocs}
			if len(c.Indexes) > 0 {
				st.Title = fmt.Sprintf("Rebuild text indexes in %s (%s), then accept the new sorting version", d.Name, c.Name)
				st.Detail = "Rebuild every index listed before the last command, which only silences the warning. A unique index that fails to rebuild has duplicates to clean up first."
				st.Commands = []string{"REINDEX INDEX CONCURRENTLY <index>;  -- for each one", refresh}
				st.Objects = in(d.Name, c.Indexes)
			}
			out = append(out, st)
		}
	}
	return out
}

// collationIndexes counts indexes whose order depends on glibc or ICU.
func collationIndexes(s *inspect.Snapshot) int {
	seen := map[string]bool{}
	for _, d := range s.Databases {
		for _, c := range d.Collations {
			for _, i := range in(d.Name, c.Indexes) {
				seen[i] = true
			}
		}
	}
	return len(seen)
}

// collationNotes says where a change could not be ruled out.
func collationNotes(s *inspect.Snapshot) []string {
	var dbs []string
	for _, d := range s.Databases {
		for _, c := range d.Collations {
			if len(c.Indexes) > 0 && (c.Recorded == "" || c.Actual == "") {
				dbs = append(dbs, fmt.Sprintf("%s (%s)", d.Name, c.Name))
			}
		}
	}
	if len(dbs) == 0 {
		return nil
	}
	return []string{"WARNING: PostgreSQL has no text sorting version to compare for " + strings.Join(dbs, ", ") +
		". If glibc or ICU changed since these databases were created, their text indexes may need a rebuild."}
}
