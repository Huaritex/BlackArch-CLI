package evidenceqa

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/recipes"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
)

func TestEvidenceAnswersAndSources(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"127.0.0.1"}}, "Ejercicio local"); err != nil {
		t.Fatal(err)
	}
	requireAnswer := func(question string, selection Selection, status string) Answer {
		t.Helper()
		answer, err := Ask(ctx, dir, question, selection)
		if err != nil || answer.Status != status {
			t.Fatalf("%q: %+v %v", question, answer, err)
		}
		return answer
	}

	requireAnswer("¿Quién abrió el archivo?", Selection{}, "unsupported")
	requireAnswer("¿Qué cambió?", Selection{}, "insufficient_evidence")
	requireAnswer("servicios observados", Selection{}, "insufficient_evidence")

	var saved []workhistory.Entry
	for _, recipe := range recipes.List() {
		summary, err := recipe.Verify(ctx)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := workhistory.Save(ctx, dir, workhistory.Record{
			SourceName: recipe.ID + ".pcap", SourceSHA256: fmt.Sprintf("%x", sha256.Sum256(recipe.Sample())), Summary: summary,
		})
		if err != nil {
			t.Fatal(err)
		}
		saved = append(saved, entry)
	}
	protocols := requireAnswer("¿Qué protocolos aparecen?", Selection{Entry: saved[0].ID}, "answered")
	if !strings.Contains(protocols.Answer, "ipv4_tcp: 1") || len(protocols.Citations) != 1 ||
		protocols.Citations[0].SourceSHA256 != saved[0].SourceSHA256 {
		t.Fatalf("missing protocol or citation: %+v", protocols)
	}
	udp := requireAnswer("¿Hubo tráfico UDP?", Selection{Entry: saved[0].ID}, "answered")
	if !strings.Contains(udp.Answer, "1 paquetes clasificados como UDP") || len(udp.Citations) != 1 {
		t.Fatalf("missing UDP observation: %+v", udp)
	}
	changes := requireAnswer("¿Qué cambió?", Selection{Before: saved[0].ID, After: saved[1].ID}, "answered")
	if !strings.Contains(changes.Answer, "Paquetes: 2 → 1") || len(changes.Citations) != 2 {
		t.Fatalf("incorrect comparison: %+v", changes)
	}
	if _, err := Ask(ctx, dir, "cambios", Selection{Before: saved[0].ID}); err == nil {
		t.Fatal("accepted an incomplete pair")
	}

	const scan = `<nmaprun scanner="nmap"><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`
	imported, err := findings.ImportNmap(ctx, dir, strings.NewReader(scan))
	if err != nil {
		t.Fatal(err)
	}
	services := requireAnswer("¿Qué servicios se observaron?", Selection{}, "answered")
	if !strings.Contains(services.Answer, "8080/tcp \"http\" [E1]") || len(services.Citations) != 1 ||
		services.Citations[0].SourceSHA256 != imported.Evidence.SHA256 {
		t.Fatalf("incorrect service citation: %+v", services)
	}
}
