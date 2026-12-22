package cmd

import (
	"context"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
)

func TestFindingsOutputMarksGuessedServices(t *testing.T) {
	dir := t.TempDir() + "/lab"
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.1"}}, "autorizado"); err != nil {
		t.Fatal(err)
	}
	for _, scan := range []struct{ when, service string }{
		{"100", `<service name="http" product="SimpleHTTPServer" version="0.6" method="probed"/>`},
		{"200", `<service name="http-proxy" method="table" conf="3"/>`},
	} {
		xml := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="open"/>` + scan.service + `</port></ports></host><runstats><finished time="` + scan.when + `" exit="success"/></runstats></nmaprun>`
		if _, err := findings.ImportNmap(context.Background(), dir, strings.NewReader(xml)); err != nil {
			t.Fatal(err)
		}
	}
	for args, want := range map[string]string{
		"findings list":   "adivinado por puerto: http-proxy",
		"findings assets": "el último solo adivinó http-proxy",
	} {
		c, out := commandIO("")
		rootCmd.SetOut(out)
		rootCmd.SetArgs(append(strings.Fields(args), "--engagement", dir))
		if err := rootCmd.ExecuteContext(c.Context()); err != nil {
			t.Fatal(err)
		}
		if got := out.String(); !strings.Contains(got, want) || !strings.Contains(got, "SimpleHTTPServer") {
			t.Errorf("%s: falta %q en %s", args, want, got)
		}
		rootCmd.SetOut(nil)
		rootCmd.SetArgs(nil)
	}
}
