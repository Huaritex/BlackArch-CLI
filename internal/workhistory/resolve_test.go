package workhistory

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/recipes"
)

func TestMatchPrefix(t *testing.T) {
	a, b := "abcdef12"+strings.Repeat("0", 56), "abcdef12"+strings.Repeat("1", 56)
	ids := []string{a, b}
	for _, tc := range []struct{ selector, want, wantErr string }{
		{a, a, ""},
		{"abcdef120", a, ""},
		{"abcdef12", "", "ambiguo"},
		{"abcdef1", "", "al menos 8"},
		{"ABCDEF120", "", "al menos 8"},
		{"ffffffff", "", "ningún"},
	} {
		got, err := matchPrefix(ids, tc.selector)
		if got != tc.want || (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%q: got %q, %v", tc.selector, got, err)
		}
	}
}

func TestResolveUniquePrefix(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"127.0.0.1"}}, "Capturas sintéticas"); err != nil {
		t.Fatal(err)
	}
	item := recipes.List()[0]
	summary, err := item.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := Save(ctx, dir, Record{SourceName: "a.pcap", SourceSHA256: digest(item.Sample()), Summary: summary})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(ctx, dir, saved.ID[:8])
	if err != nil || got.ID != saved.ID {
		t.Fatalf("Resolve: %v %v", got.ID, err)
	}
}
