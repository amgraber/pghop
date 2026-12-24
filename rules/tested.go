package rules

import (
	_ "embed"
	"slices"
)

// Tested is one upgrade of several extensions together that pghop's CI ran for real.
type Tested struct {
	From int    `yaml:"from" json:"from"`
	To   int    `yaml:"to" json:"to"`
	Date string `yaml:"date" json:"date"`
	Run  string `yaml:"run" json:"run"`
	// Compression says whether TimescaleDB came with it, from its makers' packages.
	Compression bool          `yaml:"compression" json:"compression,omitempty"`
	Extensions  []TestedMoves `yaml:"extensions" json:"extensions"`
}

// TestedMoves is one extension's version before and after.
type TestedMoves struct {
	Name string `yaml:"name" json:"name"`
	Old  string `yaml:"old" json:"old"`
	New  string `yaml:"new" json:"new"`
}

// The results belong to this version of pghop, so they are not part of a rules store.
//
//go:embed tested.yaml
var testedFile []byte

// AllTested lists every tested upgrade.
func AllTested() ([]Tested, error) {
	var out []Tested
	err := Decode(testedFile, &out)
	return out, err
}

// TestedWith finds a tested upgrade that covered all these extensions together. With to = 0 it
// is the one that got furthest.
func TestedWith(from, to int, names []string) *Tested {
	all, err := AllTested()
	if err != nil || len(names) < 2 {
		return nil
	}
	var best *Tested
	for i, t := range all {
		covered := !slices.ContainsFunc(names, func(n string) bool {
			return !slices.ContainsFunc(t.Extensions, func(m TestedMoves) bool { return m.Name == n })
		})
		if covered && t.From == from && (t.To == to || to == 0 && (best == nil || t.To > best.To)) {
			best = &all[i]
		}
	}
	return best
}
