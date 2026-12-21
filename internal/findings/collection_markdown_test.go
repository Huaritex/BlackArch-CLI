package findings

import (
	"strings"
	"testing"
)

func TestCollectionMarkdownKeepsVariantProvenanceAndEscapes(t *testing.T) {
	c := Collection{Evidence: []Evidence{{SHA256: "aaa", File: "evidence/aaa.xml", Hosts: []string{"192.0.2.1"}, Observations: 1}, {SHA256: "bbb", File: "evidence/bbb.xml", Hosts: []string{"192.0.2.1"}, Observations: 1}}, Findings: []Finding{{Host: "192.0.2.1", Port: 22, Protocol: "tcp", Evidence: []string{"aaa", "bbb"}, Services: []ServiceObservation{{Name: "ssh", Product: "<script>|one", Version: "1", Evidence: []string{"aaa"}}, {Name: "ssh", Product: "two", Version: "2", Evidence: []string{"bbb"}}}}}}
	out := CollectionMarkdown(c, "Lab\n<script>")
	for _, want := range []string{"22/tcp", "&#124;one 1 (E1)", "two 2 (E2)", "E1, E2", "evidence/aaa.xml", "no vulnerabilidades confirmadas"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Fatal("HTML injection", out)
	}
	if again := CollectionMarkdown(c, "Lab\n<script>"); again != out {
		t.Fatal("nondeterministic")
	}
}
func TestCollectionMarkdownEmpty(t *testing.T) {
	out := CollectionMarkdown(Collection{}, "lab")
	if !strings.Contains(out, "Evidencias: 0") || !strings.Contains(out, "No hay puertos abiertos") {
		t.Fatal(out)
	}
}
