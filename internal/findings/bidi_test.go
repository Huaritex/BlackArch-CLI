package findings

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Meridian #10 (Trojan Source): el reporte no puede reordenar texto y el
// analista debe ver que había algo.
func TestReportsShowBidiAsVisibleEscape(t *testing.T) {
	xml := guessScan(100, "open", "<service name=\"http\" product=\"srv\u202etxt.exe\u200b\" method=\"probed\"/>")
	dir, _ := guessLab(t, xml)
	collection, err := List(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := ParseNmap(bytes.NewReader([]byte(xml)))
	if err != nil {
		t.Fatal(err)
	}
	for name, report := range map[string]string{"colección": CollectionMarkdown(collection, "lab\u202e"), "puntual": Markdown(scan, "lab")} {
		if strings.ContainsAny(report, "\u202e\u200b") || !strings.Contains(report, "srv&#92;u202etxt.exe&#92;u200b") {
			t.Errorf("%s:\n%s", name, report)
		}
	}
}
