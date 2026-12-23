package main

import (
	"strings"
	"testing"
)

func TestUnusedChildren(t *testing.T) {
	const root = executionDomain
	const branch = "FDXN3SN67NA5DKA4J2GOK7BVQI."
	const empty = "enrtree-branch:"
	live := records{root: "root", branch + root: empty}
	cloud := records{
		root:                           "root",
		strings.ToLower(branch) + root: empty,
		strings.ToLower(branch) + "beacon." + root: empty,
		strings.Repeat("a", 26) + "." + root:       "enr:wrong-hash",
	}
	got, err := unusedChildren(root, live, cloud)
	if err != nil || len(got) != 0 {
		t.Fatalf("active or unrelated record selected: %v, %v", got, err)
	}
	live = records{root: "root", "new." + root: "new"}
	if _, err := unusedChildren(root, live, cloud); err == nil {
		t.Fatal("accepted missing child")
	}
	cloud["new."+root] = "new"
	got, err = unusedChildren(root, live, cloud)
	if err != nil || len(got) != 1 || got[0] != strings.ToLower(branch)+root {
		t.Fatalf("expected only the stale branch: %v, %v", got, err)
	}
	cloud[root] = "different root"
	if _, err := unusedChildren(root, live, cloud); err == nil {
		t.Fatal("accepted mismatched roots")
	}
}
