package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/recipes"
)

func TestRecipeSamplesMatchWorkflowOutput(t *testing.T) {
	previous := jsonOutput
	t.Cleanup(func() { jsonOutput = previous })
	jsonOutput = true
	for _, recipe := range recipes.List() {
		t.Run(recipe.ID, func(t *testing.T) {
			cmd, out := commandIO("")
			path := filepath.Join(t.TempDir(), "example.pcap")
			if err := exportRecipeSample(cmd, []string{recipe.ID, path}); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if err := summarizePCAP(cmd, path, false); err != nil {
				t.Fatal(err)
			}
			var actual recipes.Expected
			if err := json.Unmarshal(out.Bytes(), &actual); err != nil {
				t.Fatal(err)
			}
			if actual.Packets != recipe.Expected.Packets || actual.TruncatedPackets != recipe.Expected.TruncatedPackets {
				t.Fatalf("workflow diverged from recipe: %s", out)
			}
			if err := verifyRecipe(cmd, []string{recipe.ID}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRecipeExportPreservesExistingDestination(t *testing.T) {
	cmd, out := commandIO("")
	path := filepath.Join(t.TempDir(), "example.pcap")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exportRecipeSample(cmd, []string{"pcap-protocols", path}); err == nil || out.Len() != 0 {
		t.Fatalf("expected refusal without success output: %v %s", err, out)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "original" {
		t.Fatalf("destination modified: %q %v", content, err)
	}
}
