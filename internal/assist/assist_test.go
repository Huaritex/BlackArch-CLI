package assist

import (
	"context"
	"errors"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func openTestDB(t *testing.T) *store.DB {
	t.Helper()

	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error inesperado: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close() error inesperado: %v", err)
		}
	})

	return db
}

func seedTools(t *testing.T, db *store.DB, tools []store.Tool) {
	t.Helper()
	if err := db.UpsertTools(context.Background(), tools); err != nil {
		t.Fatalf("UpsertTools() error inesperado: %v", err)
	}
}

var wifiTools = []store.Tool{
	{Name: "aircrack-ng", Version: "1.7-1", Description: "A key cracker for 802.11b wireless networks, captures handshakes", Category: "wireless", Homepage: "https://aircrack-ng.org"},
	{Name: "reaver", Version: "1.6.6-1", Description: "Brute force attack against WiFi Protected Setup wireless", Category: "wireless", Homepage: "https://example.com/reaver"},
	{Name: "nmap", Version: "7.94-1", Description: "Network exploration tool and security scanner", Category: "scanner", Homepage: "https://nmap.org"},
}

func TestRecommend_FiltersHallucinatedNames(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, wifiTools)

	r := &Recommender{
		DB: db,
		Chat: func(ctx context.Context, system, user string) (string, error) {
			// El modelo "alucina" una tool inexistente junto con una real.
			return `[{"name":"aircrack-ng","reason":"captura handshakes WPA2"},{"name":"wifite-inventado","reason":"esta no existe en el catálogo"}]`, nil
		},
	}

	recs, fromAI, err := r.Recommend(context.Background(), "necesito capturar un handshake wpa2 wireless")
	if err != nil {
		t.Fatalf("Recommend() error inesperado: %v", err)
	}
	if !fromAI {
		t.Fatal("Recommend() debería indicar que las recomendaciones vinieron de IA")
	}
	if len(recs) != 1 || recs[0].Tool.Name != "aircrack-ng" {
		t.Fatalf("Recommend() = %+v, se esperaba solo aircrack-ng (el nombre inventado debe descartarse)", recs)
	}
	if recs[0].Reason == "" {
		t.Error("Recommend() debería conservar la razón del pick válido")
	}
}

func TestRecommend_AllPicksHallucinatedFallsBack(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, wifiTools)

	r := &Recommender{
		DB: db,
		Chat: func(ctx context.Context, system, user string) (string, error) {
			return `[{"name":"herramienta-inventada","reason":"no existe"}]`, nil
		},
	}

	recs, fromAI, err := r.Recommend(context.Background(), "necesito auditar una red wireless")
	if err != nil {
		t.Fatalf("Recommend() error inesperado: %v", err)
	}
	if fromAI {
		t.Error("Recommend() no debería marcar fromAI si todos los picks fueron descartados")
	}
	if len(recs) == 0 {
		t.Fatal("Recommend() debería degradar a candidatos FTS en lugar de devolver vacío")
	}
}

func TestRecommend_NoCandidatesSkipsChat(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, wifiTools)

	called := false
	r := &Recommender{
		DB: db,
		Chat: func(ctx context.Context, system, user string) (string, error) {
			called = true
			return "[]", nil
		},
	}

	recs, fromAI, err := r.Recommend(context.Background(), "algo que no matchea nada en absoluto zzzqqq")
	if err != nil {
		t.Fatalf("Recommend() error inesperado: %v", err)
	}
	if called {
		t.Error("Recommend() no debería llamar a Chat si no hay candidatos locales")
	}
	if fromAI {
		t.Error("Recommend() sin candidatos no debería marcar fromAI")
	}
	if len(recs) != 0 {
		t.Fatalf("Recommend() = %+v, se esperaba vacío", recs)
	}
}

func TestRecommend_FallsBackToFTSWhenChatFails(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, wifiTools)

	r := &Recommender{
		DB: db,
		Chat: func(ctx context.Context, system, user string) (string, error) {
			return "", errors.New("openrouter no disponible")
		},
	}

	recs, fromAI, err := r.Recommend(context.Background(), "necesito auditar una red wireless")
	if err != nil {
		t.Fatalf("Recommend() error inesperado: %v", err)
	}
	if fromAI {
		t.Error("Recommend() con Chat fallando no debería marcar fromAI")
	}
	if len(recs) == 0 {
		t.Fatal("Recommend() debería degradar a candidatos FTS en lugar de devolver vacío")
	}
	for _, rec := range recs {
		if rec.Reason != "" {
			t.Errorf("recomendación de fallback %q no debería traer razón de IA", rec.Tool.Name)
		}
	}
}

func TestRecommend_NilChatFallsBackToFTS(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, wifiTools)

	r := &Recommender{DB: db}

	recs, fromAI, err := r.Recommend(context.Background(), "necesito auditar una red wireless")
	if err != nil {
		t.Fatalf("Recommend() error inesperado: %v", err)
	}
	if fromAI {
		t.Error("Recommend() sin Chat configurado no debería marcar fromAI")
	}
	if len(recs) == 0 {
		t.Fatal("Recommend() debería devolver candidatos FTS aunque no haya Chat")
	}
}

func TestRecommend_MalformedJSONFallsBack(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, wifiTools)

	r := &Recommender{
		DB: db,
		Chat: func(ctx context.Context, system, user string) (string, error) {
			return "esto no es JSON en absoluto", nil
		},
	}

	recs, fromAI, err := r.Recommend(context.Background(), "necesito auditar una red wireless")
	if err != nil {
		t.Fatalf("Recommend() error inesperado: %v", err)
	}
	if fromAI {
		t.Error("Recommend() con JSON malformado no debería marcar fromAI")
	}
	if len(recs) == 0 {
		t.Fatal("Recommend() debería degradar a candidatos FTS ante JSON malformado")
	}
}

func TestRecommend_CapsToMaxResults(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, []store.Tool{
		{Name: "tool-a", Description: "wireless scanning tool alpha", Category: "wireless"},
		{Name: "tool-b", Description: "wireless scanning tool beta", Category: "wireless"},
		{Name: "tool-c", Description: "wireless scanning tool gamma", Category: "wireless"},
	})

	r := &Recommender{
		DB:         db,
		MaxResults: 2,
		Chat: func(ctx context.Context, system, user string) (string, error) {
			return `[{"name":"tool-a","reason":"a"},{"name":"tool-b","reason":"b"},{"name":"tool-c","reason":"c"}]`, nil
		},
	}

	recs, _, err := r.Recommend(context.Background(), "necesito escanear redes wireless")
	if err != nil {
		t.Fatalf("Recommend() error inesperado: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("Recommend() devolvió %d recomendaciones, se esperaban 2 (MaxResults)", len(recs))
	}
}

func TestExtractKeywords_FiltersStopwordsAndKeepsDigits(t *testing.T) {
	got := extractKeywords("Necesito capturar un handshake WPA2 para una auditoría wireless")

	want := map[string]bool{"capturar": true, "handshake": true, "wpa2": true, "auditoría": true, "wireless": true}
	if len(got) != len(want) {
		t.Fatalf("extractKeywords() = %v, se esperaban %d keywords", got, len(want))
	}
	for _, kw := range got {
		if !want[kw] {
			t.Errorf("extractKeywords() incluyó %q inesperadamente", kw)
		}
	}
}

func TestRecommend_AbstainsAfterSynonymMatch(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, []store.Tool{{Name: "sample-tool", Description: "Network scanner", Category: "scanner"}})
	called := false
	r := &Recommender{
		DB: db,
		Chat: func(_ context.Context, _, _ string) (string, error) {
			called = true
			return "[]", nil
		},
	}
	results, fromAI, err := r.Recommend(context.Background(), "Necesito un escáner")
	if err != nil || !called || !fromAI || len(results) != 0 {
		t.Fatalf("Recommend() = %v, %v, %v; chat invocado: %v", results, fromAI, err, called)
	}
}

func TestRecommend_OnFallbackReportsCause(t *testing.T) {
	db := openTestDB(t)
	seedTools(t, db, wifiTools)
	boom := errors.New("HTTP 404")
	var got error
	r := &Recommender{DB: db, OnFallback: func(c error) { got = c },
		Chat: func(context.Context, string, string) (string, error) { return "", boom }}
	recs, fromAI, err := r.Recommend(context.Background(), "necesito capturar un handshake wpa2 wireless")
	if err != nil || fromAI || len(recs) == 0 {
		t.Fatalf("recs=%v fromAI=%v err=%v", recs, fromAI, err)
	}
	if !errors.Is(got, boom) {
		t.Fatalf("OnFallback no recibió la causa: %v", got)
	}
	got = nil
	r.Chat = func(context.Context, string, string) (string, error) { return "no es json", nil }
	if _, _, err := r.Recommend(context.Background(), "necesito capturar un handshake wpa2 wireless"); err != nil || got == nil {
		t.Fatalf("respuesta inválida debe notificar: %v %v", got, err)
	}
	// sin Chat configurado no es un fallo: no se notifica
	got = nil
	r.Chat = nil
	_, _, _ = r.Recommend(context.Background(), "necesito capturar un handshake wpa2 wireless")
	if got != nil {
		t.Fatal("sin Chat no hay degradación que avisar")
	}
}
