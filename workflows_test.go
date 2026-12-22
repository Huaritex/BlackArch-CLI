package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Una etiqueta como @v4 puede moverse; las actions se fijan por commit.
func TestWorkflowActionsArePinnedBySHA(t *testing.T) {
	files, err := filepath.Glob(".github/workflows/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("sin workflows: %v", err)
	}
	uses := regexp.MustCompile(`(?m)^\s*(?:-\s*)?uses:\s*(\S+)`)
	pinned := regexp.MustCompile(`@[0-9a-f]{40}$`)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range uses.FindAllStringSubmatch(string(data), -1) {
			if !strings.HasPrefix(match[1], "./") && !pinned.MatchString(match[1]) {
				t.Errorf("%s: %s sin fijar por SHA", file, match[1])
			}
		}
	}
}
