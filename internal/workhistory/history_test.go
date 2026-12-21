package workhistory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/recipes"
)

func TestArchiveAndCompare(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"127.0.0.1"}}, "Capturas sintéticas"); err != nil {
		t.Fatal(err)
	}
	if entries, err := List(ctx, dir); err != nil || len(entries) != 0 {
		t.Fatalf("empty history: %v %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(dir, directory)); !os.IsNotExist(err) {
		t.Fatalf("list created a directory: %v", err)
	}
	items := recipes.List()
	var entries []Entry
	for _, item := range items {
		summary, err := item.Verify(ctx)
		if err != nil {
			t.Fatal(err)
		}
		record := Record{SourceName: item.ID + ".pcap", SourceSHA256: digest(item.Sample()), Summary: summary}
		before, err := Save(ctx, dir, record)
		if err != nil {
			t.Fatal(err)
		}
		repeated, err := Save(ctx, dir, record)
		if err != nil || repeated.ID != before.ID {
			t.Fatalf("duplicate record: %v %v", repeated, err)
		}
		entries = append(entries, before)
	}
	if saved, err := List(ctx, dir); err != nil || len(saved) != 2 {
		t.Fatalf("list: %v %v", saved, err)
	}
	comparison := Compare(entries[0], entries[1])
	if comparison.SameSource || comparison.Packets != (Counts{2, 1}) ||
		comparison.Protocols["ipv4_tcp"] != (Counts{1, 0}) {
		t.Fatalf("comparison: %+v", comparison)
	}
	entries[1].Summary.LinkType = 101
	if result := Compare(entries[0], entries[1]); result.ComparableProtocols || len(result.Protocols) != 0 {
		t.Fatalf("incompatible protocol comparison: %+v", result)
	}
	path := filepath.Join(dir, directory, entries[0].ID+".json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Get(dir, entries[0].ID); err == nil || !strings.Contains(err.Error(), "huella") {
		t.Fatalf("unverified record: %v", err)
	}
	if _, err := Get(dir, "../scope"); err == nil {
		t.Fatal("accepted malformed history id")
	}
}
