package catalog

import (
	"context"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func TestArchToolsEmbeddedListIsValid(t *testing.T) {
	tools, err := ArchTools()
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) < 50 {
		t.Fatalf("lista demasiado corta: %d", len(tools))
	}
	names := map[string]Tool{}
	for _, tool := range tools {
		if tool.Origin != OriginArch || tool.Version != "" {
			t.Errorf("%s: origin=%q version=%q", tool.Name, tool.Origin, tool.Version)
		}
		names[tool.Name] = tool
	}
	for _, must := range []string{"nmap", "sqlmap", "hashcat", "john", "hydra", "aircrack-ng", "gobuster", "nikto", "masscan"} {
		if _, ok := names[must]; !ok {
			t.Errorf("falta %s, la razón de ser de la lista", must)
		}
	}
}

func TestMergeArchBlackArchWinsOnConflict(t *testing.T) {
	in := []Tool{{Name: "nmap", Version: "9", Description: "de blackarch", Category: "blackarch-scanner"}, {Name: "solo-ba", Version: "1"}}
	merged, err := MergeArch(in)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, tool := range merged {
		if tool.Name == "nmap" {
			count++
			if tool.Description != "de blackarch" || tool.Origin == OriginArch {
				t.Fatalf("BlackArch debe ganar: %+v", tool)
			}
		}
	}
	if count != 1 || len(merged) <= len(in) {
		t.Fatalf("count=%d len=%d", count, len(merged))
	}
}

type staticSource []Tool

func (f staticSource) Fetch(context.Context) ([]Tool, error) { return f, nil }

func TestSyncWithArchStoresOrigin(t *testing.T) {
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	res, err := SyncWithSource(context.Background(), db, WithArch(staticSource{{Name: "cupp", Version: "1", Description: "d", Category: "blackarch-misc", Homepage: "h"}}))
	if err != nil || res.ToolCount < 50 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	ba, err := db.GetTool(context.Background(), "cupp")
	if err != nil || ba.Origin != store.OriginBlackArch {
		t.Fatalf("%+v %v", ba, err)
	}
	nm, err := db.GetTool(context.Background(), "nmap")
	if err != nil || nm.Origin != store.OriginArch || nm.Category != "blackarch-scanner" {
		t.Fatalf("%+v %v", nm, err)
	}
	found, err := db.Search(context.Background(), "nmap", "")
	if err != nil || len(found) == 0 || found[0].Name != "nmap" {
		t.Fatalf("search nmap: %+v %v", found, err)
	}
}
