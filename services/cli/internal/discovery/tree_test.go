package discovery

import "testing"

func TestTreeHashVector(t *testing.T) {
	hash, err := TreeHash([]TreeFile{
		{Path: "scripts/run.sh", Content: []byte("#!/bin/sh\n"), Executable: true},
		{Path: "SKILL.md", Content: []byte("# x\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = "sha256:b7057e7ed7026e02d1f885bbb8be7eef5329bb01f3b7d2ac3b672d68fc6fc373"
	if hash != want {
		t.Fatalf("tree hash = %s, want %s", hash, want)
	}
}
