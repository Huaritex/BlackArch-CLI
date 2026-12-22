package cmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/recipes"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
)

// Ninguna sección del reporte puede llevar bidi, y una adivinanza sale marcada.
func TestFullReportHasNoBidiAndMarksGuesses(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir() + "/lab\u202e"
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.1"}}, "autorizado"); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, scan := range []struct{ when, port, service string }{
		{"100", "22", "<service name=\"ssh\" product=\"a\u202eb\" method=\"probed\"/>"},
		{"200", "8080", `<service name="http-proxy" method="table"/>`},
	} {
		xml := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="` + scan.port + `"><state state="open"/>` + scan.service + `</port></ports></host><runstats><finished time="` + scan.when + `" exit="success"/></runstats></nmaprun>`
		result, err := findings.ImportNmap(ctx, dir, strings.NewReader(xml))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, result.Evidence.SHA256)
	}
	item := recipes.List()[0]
	summary, err := item.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workhistory.Save(ctx, dir, workhistory.Record{SourceName: "c\u202ed.pcap", SourceSHA256: ids[0], Summary: summary}); err != nil {
		t.Fatal(err)
	}
	c, out := commandIO("")
	rootCmd.SetOut(out)
	rootCmd.SetArgs([]string{"report", "--engagement", dir, "--before", ids[0], "--after", ids[1], "--include-pcap", "--include-provenance", "--json"})
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetArgs(nil)
		jsonOutput = false
		command, _, err := rootCmd.Find([]string{"report"})
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"engagement", "before", "after", "include-pcap", "include-provenance"} {
			flag := command.Flags().Lookup(name)
			_ = flag.Value.Set(flag.DefValue)
		}
	})
	if err := rootCmd.ExecuteContext(c.Context()); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Markdown string `json:"markdown"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(got.Markdown, '\u202e') || !strings.Contains(got.Markdown, "http-proxy (E") || !strings.Contains(got.Markdown, "(adivinado)") || !strings.Contains(got.Markdown, "Resúmenes PCAP") {
		t.Fatalf("reporte:\n%s", got.Markdown)
	}
}
