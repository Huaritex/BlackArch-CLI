package capabilities

import (
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func TestMatchesRequiresDocumentedCurrentVersion(t *testing.T) {
	cards, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	card := cards["packetq"]
	if card.Version == "" {
		t.Fatal("missing reviewed catalog version")
	}
	tool := store.Tool{Name: "packetq", Version: card.Version}
	if !Matches(tool, cards, "pcap", "json") || Matches(tool, cards, "pcapng", "json") {
		t.Fatal("formats must match both documented facets")
	}
	tool.Version += "-changed"
	if Describe(tool, cards).Status != "stale" || Matches(tool, cards, "pcap", "json") {
		t.Fatal("a card for a different version must not satisfy filters")
	}
	if Describe(store.Tool{Name: "unreviewed"}, cards).Status != "unknown" ||
		Matches(store.Tool{Name: "unreviewed"}, cards, "pcap", "") {
		t.Fatal("unknown formats must not satisfy filters")
	}
}

func TestStaleCardsAndBinaryVerification(t *testing.T) {
	cards, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	tools := []store.Tool{
		{Name: "pcapfix", Version: cards["pcapfix"].Version},
		{Name: "packetq", Version: cards["packetq"].Version + "-new"},
		{Name: "unknown", Version: "1"},
	}
	got := StaleCards(tools, cards)
	if len(got) != 1 || got[0].Tool != "packetq" || got[0].ReviewedVersion == got[0].CatalogVersion {
		t.Fatalf("unexpected stale cards: %+v", got)
	}
	card := cards["pcapfix"]
	card.Verification = BinaryTest
	if err := card.validateVerification(); err == nil {
		t.Fatal("accepted binary verification without evidence")
	}
	card.TestedBinaryVersion, card.TestReference = "1.1.7", "docs/pruebas-pendientes.md"
	if err := card.validateVerification(); err != nil {
		t.Fatal(err)
	}
}
