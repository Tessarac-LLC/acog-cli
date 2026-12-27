//go:build unix

package cli

import (
	"os"
	"testing"
)

func TestProcessGroupsIncludeSupplementary(t *testing.T) {
	got := processGroups()
	gs, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	for _, g := range gs {
		found := false
		for _, h := range got {
			if h == uint32(g) {
				found = true
			}
		}
		if !found {
			t.Fatalf("supplementary group %d missing from %v (fsGroup is a supplementary group)", g, got)
		}
	}
}
