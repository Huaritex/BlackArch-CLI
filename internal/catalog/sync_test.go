package catalog

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

type fixedSource struct {
	tools []Tool
	err   error
}

func (s fixedSource) Fetch(context.Context) ([]Tool, error) { return s.tools, s.err }

func TestSyncWithSource(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	result, err := SyncWithSource(ctx, db, fixedSource{tools: []Tool{{Name: "nmap", Version: "1", Category: "scanner"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.ToolCount != 1 || result.CategoryCount != 1 {
		t.Fatalf("result = %+v", result)
	}
	tool, err := db.GetTool(ctx, "nmap")
	if err != nil || tool.Version != "1" {
		t.Fatalf("stored tool = %+v %v", tool, err)
	}
	expected := errors.New("offline")
	if _, err := SyncWithSource(ctx, db, fixedSource{err: expected}); !errors.Is(err, expected) {
		t.Fatalf("error = %v", err)
	}
	if _, err := SyncWithSource(ctx, db, fixedSource{}); err == nil {
		t.Fatal("empty source accepted")
	}
	if _, err := SyncWithSource(ctx, db, nil); err == nil {
		t.Fatal("nil source accepted")
	}
	count, _, _ := db.Stats(ctx)
	if count != 1 {
		t.Fatal("failed sync modified catalog")
	}
}

func TestBlackArchSourceFetch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("nmap|1|Network scanner|scanner|https://nmap.org\n"))
	}))
	defer server.Close()
	source := BlackArchSource{URL: server.URL, HTTPClient: server.Client()}
	tools, err := source.Fetch(context.Background())
	if err != nil || len(tools) != 1 || tools[0].Name != "nmap" {
		t.Fatalf("Fetch = %+v %v", tools, err)
	}
	source.URL += "/fail"
	if _, err := source.Fetch(context.Background()); err == nil {
		t.Fatal("HTTP failure ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Fetch(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation = %v", err)
	}
}

func TestSyncUncategorizedAndFailureKeepsPrevious(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := SyncWithSource(ctx, db, fixedSource{tools: []Tool{{Name: "a", Category: "x"}, {Name: "b"}}})
	if err != nil || r.Uncategorized != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := SyncWithSource(ctx, db, fixedSource{tools: nil}); err == nil {
		t.Fatal("empty source accepted")
	}
	if ok, _ := db.IsSynced(ctx); !ok {
		t.Fatal("failed resync dropped catalog")
	}
}

func openMem(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

type statsSource struct {
	fixedSource
	stats ParseStats
}

func (s statsSource) FetchWithStats(context.Context) ([]Tool, ParseStats, error) {
	return s.tools, s.stats, s.err
}

func TestSyncRejectsTooManySkippedKeepsCatalog(t *testing.T) {
	ctx := context.Background()
	db := openMem(t)
	if _, err := SyncWithSource(ctx, db, fixedSource{tools: []Tool{{Name: "a", Category: "x"}, {Name: "b", Category: "x"}}}); err != nil {
		t.Fatal(err)
	}
	bad := statsSource{fixedSource{tools: []Tool{{Name: "z", Category: "q"}, {Name: "y", Category: "q"}}}, ParseStats{Lines: 100, Skipped: 98}}
	if _, err := SyncWithSource(ctx, db, bad); err == nil {
		t.Fatal("source with 98% skipped accepted")
	}
	if _, err := db.GetTool(ctx, "a"); err != nil {
		t.Fatalf("catalog lost: %v", err)
	}
	// 1% exacto se tolera y se informa.
	ok := statsSource{fixedSource{tools: []Tool{{Name: "a", Category: "x"}, {Name: "b", Category: "x"}}}, ParseStats{Lines: 100, Skipped: 1}}
	r, err := SyncWithSource(ctx, db, ok)
	if err != nil || r.Skipped != 1 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestSyncRejectsTruncatedSource(t *testing.T) {
	ctx := context.Background()
	db := openMem(t)
	var many []Tool
	for _, n := range []string{"a", "b", "c", "d"} {
		many = append(many, Tool{Name: n, Category: "x"})
	}
	if _, err := SyncWithSource(ctx, db, fixedSource{tools: many}); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncWithSource(ctx, db, fixedSource{tools: many[:1]}); err == nil {
		t.Fatal("25% catalog accepted")
	}
	if n, _, _ := db.Stats(ctx); n != 4 {
		t.Fatalf("catalog modified: %d", n)
	}
	if _, err := SyncWithSource(ctx, db, fixedSource{tools: many[:2]}); err != nil {
		t.Fatalf("50%% must be accepted: %v", err)
	}
}

func TestFetchBodyLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 50; i++ {
			_, _ = w.Write([]byte("nmap|1|Network scanner|scanner|https://nmap.org\n"))
		}
	}))
	defer server.Close()
	src := BlackArchSource{URL: server.URL, HTTPClient: server.Client(), MaxBytes: 100}
	if _, err := src.Fetch(context.Background()); err == nil {
		t.Fatal("oversized body accepted")
	}
	src.MaxBytes = 1 << 20
	if tools, err := src.Fetch(context.Background()); err != nil || len(tools) != 50 {
		t.Fatalf("%d %v", len(tools), err)
	}
}

func TestFetchPartialHTMLRejectedBySync(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>\n<body>\nerror\n</body>\nnmap|1|d|c|h\n</html>\n"))
	}))
	defer server.Close()
	ctx := context.Background()
	db := openMem(t)
	if _, err := SyncWithSource(ctx, db, BlackArchSource{URL: server.URL, HTTPClient: server.Client()}); err == nil {
		t.Fatal("html error page accepted")
	}
	if ok, _ := db.IsSynced(ctx); ok {
		t.Fatal("catalog written from bad source")
	}
}
