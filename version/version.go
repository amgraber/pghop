// Package version compares PostgreSQL and extension version numbers.
package version

import (
	"strconv"
	"strings"
)

// Parse returns the leading numeric parts of a version: "16.16 (Ubuntu)" gives [16 16].
func Parse(s string) []int {
	var out []int
	for _, p := range strings.Split(strings.TrimSpace(s), ".") {
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		n, err := strconv.Atoi(p[:end])
		if err != nil {
			break
		}
		out = append(out, n)
		if end < len(p) {
			break
		}
	}
	return out
}

// Compare returns -1, 0 or 1. Missing parts count as zero.
func Compare(a, b string) int {
	x, y := Parse(a), Parse(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var m, n int
		if i < len(x) {
			m = x[i]
		}
		if i < len(y) {
			n = y[i]
		}
		if m != n {
			if m < n {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Less reports whether a is older than b.
func Less(a, b string) bool { return Compare(a, b) < 0 }

// Line returns the release line: one part for PostgreSQL ("16"), two for extensions ("0.8").
func Line(v string, parts int) string {
	p := Parse(v)
	out := make([]string, 0, parts)
	for i := 0; i < parts; i++ {
		n := 0
		if i < len(p) {
			n = p[i]
		}
		out = append(out, strconv.Itoa(n))
	}
	return strings.Join(out, ".")
}

// Major returns the first version part, or 0.
func Major(v string) int {
	if p := Parse(v); len(p) > 0 {
		return p[0]
	}
	return 0
}
