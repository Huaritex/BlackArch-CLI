package cmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/localstate"
	"github.com/huaritex/blackarch-cli/internal/playbook"
	"github.com/huaritex/blackarch-cli/internal/store"
)

func TestShowJSONTranslateErrorAndSanitizedContent(t *testing.T) {
	seedCatalog(t)
	db, err := openOrCreateDB(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	evil := store.Tool{Name: "zz-osc", Description: "scanner\x1b]52;c;ZXZpbA==\x07 de red", Category: "x", Version: "1"}
	if err := db.UpsertTools(context.Background(), []store.Tool{evil}); err != nil {
		t.Fatal(err)
	}
	db.Close()

	t.Setenv("BLACKARCH_AI_PROVIDER", "openrouter")
	t.Setenv("OPENROUTER_API_KEY", "")
	showFlags(t)
	jsonOutput, showOffline, showNoTranslate, showMetaOnly = true, false, false, true

	c, out := commandIO("")
	if err := runShow(c, []string{"zz-osc"}); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("JSON inválido %q: %v", out.String(), err)
	}
	if msg, _ := got["translate_error"].(string); msg == "" {
		t.Errorf("falta translate_error: %v", got)
	}
	if got["translated"] != false {
		t.Errorf("translated = %v", got["translated"])
	}
	if content, _ := got["content"].(string); strings.ContainsRune(content, 0x1b) || strings.Contains(content, "]52;") {
		t.Errorf("content sin sanear: %q", content)
	}

	// Sin fallo de traducción, el campo no aparece.
	showNoTranslate = true
	c, out = commandIO("")
	if err := runShow(c, []string{"zz-osc"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "translate_error") {
		t.Errorf("translate_error no debería aparecer: %s", out.String())
	}
}

func TestInstallableToolsExcludesUnknown(t *testing.T) {
	p := playbook.Playbook{Steps: []playbook.Step{{Tool: "a"}, {Tool: "b"}, {Tool: "a"}, {Tool: "c"}}}
	states := map[string]localstate.StepStatus{
		"a": {Tool: "a", State: localstate.StateMissing},
		"b": {Tool: "b", State: localstate.StateUnknown},
		"c": {Tool: "c", State: localstate.StateMissingNoCatalog},
	}
	inCat := map[string]playbook.ResolvedStep{"a": {Tool: store.Tool{Name: "a"}}}
	got := installableTools(p, states, inCat)
	if len(got) != 1 || got[0] != "a" {
		t.Fatalf("got %v", got)
	}
}
