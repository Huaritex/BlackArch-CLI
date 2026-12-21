package cmd

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/store"
)

func TestLocalFeedbackLifecycle(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tools := []store.Tool{{Name: "alpha", Description: "file scanner"}, {Name: "bravo", Description: "file scanner"}}
	if err := db.UpsertTools(ctx, tools); err != nil {
		t.Fatal(err)
	}
	recs := []assist.Recommendation{{Tool: tools[0]}, {Tool: tools[1]}}
	seed := func(name string, useful bool) {
		t.Helper()
		if err := db.SetToolFeedback(ctx, name, useful); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetToolFeedback(ctx, "unknown", true); err == nil {
		t.Fatal("accepted a rating for an unknown tool")
	}
	seed("bravo", false)
	seed("bravo", true)
	items, err := db.ListToolFeedback(ctx)
	if err != nil || len(items) != 1 || !items[0].Useful {
		t.Fatalf("feedback after update: %+v, %v", items, err)
	}
	if applyToolFeedback("alpha", recs, items) || recs[0].Tool.Name != "alpha" {
		t.Fatal("personalization changed an exact result")
	}
	if !applyToolFeedback("scanner", recs, items) || recs[0].Tool.Name != "bravo" {
		t.Fatal("personalization did not promote a positively rated neighbor")
	}
	if err := db.RemoveToolFeedback(ctx, "bravo"); err != nil {
		t.Fatal(err)
	}
	if items, err := db.ListToolFeedback(ctx); err != nil || len(items) != 0 {
		t.Fatalf("feedback after removal: %+v, %v", items, err)
	}
}
