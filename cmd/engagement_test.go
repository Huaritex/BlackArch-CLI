package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
)

func TestEngagementCLIInitAndShowJSON(t *testing.T) {
	oldJSON := jsonOutput
	jsonOutput = true
	t.Cleanup(func() { jsonOutput = oldJSON })
	temporary := t.TempDir()
	scopePath := filepath.Join(temporary, "scope.json")
	if err := os.WriteFile(scopePath, []byte(`{"version":1,"targets":["192.0.2.0/24"],"exclude":["192.0.2.9"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	create, _, err := rootCmd.Find([]string{"engagement", "init"})
	if err != nil {
		t.Fatal(err)
	}
	if err := create.Flags().Set("scope", scopePath); err != nil {
		t.Fatal(err)
	}
	if err := create.Flags().Set("authorization", "Laboratorio autorizado"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = create.Flags().Set("scope", "")
		_ = create.Flags().Set("authorization", "")
		create.SetOut(nil)
	})
	var output bytes.Buffer
	create.SetOut(&output)
	dir := filepath.Join(temporary, "engagement")
	if err := create.RunE(create, []string{dir}); err != nil {
		t.Fatal(err)
	}
	var e engagement.Engagement
	if err := json.Unmarshal(output.Bytes(), &e); err != nil {
		t.Fatalf("JSON contaminated: %s: %v", output.String(), err)
	}
	if e.Dir != dir || e.Authorization != "Laboratorio autorizado" {
		t.Fatal(e)
	}
	show, _, err := rootCmd.Find([]string{"engagement", "show"})
	if err != nil {
		t.Fatal(err)
	}
	output.Reset()
	show.SetOut(&output)
	t.Cleanup(func() { show.SetOut(nil) })
	if err := show.RunE(show, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
}

func TestEngagementCLIRequiresScopeAndAuthorization(t *testing.T) {
	create, _, err := rootCmd.Find([]string{"engagement", "init"})
	if err != nil {
		t.Fatal(err)
	}
	if err := create.RunE(create, []string{filepath.Join(t.TempDir(), "assessment")}); err == nil {
		t.Fatal("missing scope accepted")
	}
}
