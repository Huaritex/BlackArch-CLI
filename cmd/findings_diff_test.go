package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/spf13/cobra"
)

// hostileOSC52 is an OSC 52 clipboard write in its C1 form. XML 1.0 cannot carry
// a raw or referenced ESC, so this is the representable terminal-control payload.
const hostileOSC52 = "\u009d52;c;SGVsbG8=\u009c"

func hostileScanXML(ip, scanTime, product, hostname string) string {
	names := ""
	if hostname != "" {
		names = `<hostnames><hostname name="` + hostname + `" type="PTR"/></hostnames>`
	}
	return fmt.Sprintf(`<nmaprun scanner="nmap"><host><status state="up"/><address addr="%s" addrtype="ipv4"/>%s<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="%s" version="1"/></port><port protocol="tcp" portid="23"><state state="filtered"/></port></ports></host><runstats><finished time="%s" exit="success"/></runstats></nmaprun>`,
		ip, names, product, scanTime)
}

func TestFindingsDiffRequiresEngagement(t *testing.T) {
	c, _ := commandIO("")
	c.Flags().String("engagement", "", "")
	err := runFindingsDiff(c, []string{"E1", "E2"})
	if err == nil || !strings.Contains(err.Error(), "--engagement") {
		t.Fatalf("diff without engagement: %v", err)
	}
	c2, _ := commandIO("")
	c2.Flags().String("engagement", "", "")
	if err := runFindingsAssets(c2, nil); err == nil || !strings.Contains(err.Error(), "--engagement") {
		t.Fatalf("assets without engagement: %v", err)
	}
}

func TestFindingsDiffAssetsAndListNeutralizeHostileScanData(t *testing.T) {
	oldJSON := jsonOutput
	jsonOutput = false
	t.Cleanup(func() { jsonOutput = oldJSON })
	e, _ := findingsFixture(t)
	root := t.TempDir()
	clean := filepath.Join(root, "clean.xml")
	hostile := filepath.Join(root, "hostile.xml")
	if err := os.WriteFile(clean, []byte(hostileScanXML("192.0.2.20", "1700000000", "OpenSSH", "")), 0600); err != nil {
		t.Fatal(err)
	}
	payloadHost := "h" + hostileOSC52 + ".lab.example"
	if err := os.WriteFile(hostile, []byte(hostileScanXML("192.0.2.20", "1700086400", "Evil"+hostileOSC52, payloadHost)), 0600); err != nil {
		t.Fatal(err)
	}
	// A raw ESC is not valid XML 1.0 and must be rejected before any publication.
	escaped := filepath.Join(root, "esc.xml")
	if err := os.WriteFile(escaped, []byte(hostileScanXML("192.0.2.21", "", "\x1b]52;c;SGVsbG8=\x07", "")), 0600); err != nil {
		t.Fatal(err)
	}
	c, _ := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	for _, file := range []string{clean, hostile} {
		if err := runFindingsImport(c, []string{file}); err != nil {
			t.Fatalf("import %s: %v", file, err)
		}
	}
	if err := runFindingsImport(c, []string{escaped}); err == nil {
		t.Fatal("raw ESC accepted")
	}
	scans, err := findings.ListScans(context.Background(), e.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 2 {
		t.Fatalf("expected two scans, got %d", len(scans))
	}
	first, second := scans[0].Evidence.SHA256, scans[1].Evidence.SHA256

	var outputs []string
	c, out := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	if err := runFindingsDiff(c, []string{first, second}); err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, out.String())
	out.Reset()
	if err := runFindingsAssets(c, nil); err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, out.String())
	out.Reset()
	if err := runFindingsList(c, nil); err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, out.String())
	for index, text := range outputs {
		if strings.Contains(text, "\x1b") || strings.Contains(text, "\x1b]52") || strings.ContainsRune(text, '\u009d') || strings.ContainsRune(text, '\u009c') {
			t.Fatalf("output %d leaks terminal control sequences: %q", index, text)
		}
		if strings.Contains(text, "\r") {
			t.Fatalf("output %d contains carriage return", index)
		}
	}
	if !strings.Contains(outputs[1], "192.0.2.20") {
		t.Fatalf("assets missing host: %q", outputs[1])
	}
	// The payload must reach the sanitizer: its residual text appears once in the
	// hostname column and once in the product column, and the parsed value keeps
	// the raw C1 control.
	if n := strings.Count(outputs[1], "52;c;SGVsbG8="); n != 2 {
		t.Fatalf("expected payload residue in hostname and product, got %d: %q", n, outputs[1])
	}
	if !strings.ContainsRune(scans[1].Record.Hosts[0].Hostnames[0], '\u009d') {
		t.Fatalf("parsed hostname lost the hostile payload: %q", scans[1].Record.Hosts[0].Hostnames)
	}

	jsonOutput = true
	t.Cleanup(func() { jsonOutput = oldJSON })
	for _, run := range []func(*cobra.Command) error{
		func(c *cobra.Command) error { return runFindingsAssets(c, nil) },
		func(c *cobra.Command) error { return runFindingsDiff(c, []string{first, second}) },
	} {
		jc, jout := commandIO("")
		jc.Flags().String("engagement", e.Dir, "")
		if err := run(jc); err != nil {
			t.Fatal(err)
		}
		text := jout.String()
		if strings.ContainsRune(text, '\u009d') || strings.ContainsRune(text, '\u009b') {
			t.Fatalf("raw C1 control in JSON output: %q", text)
		}
		var decoded map[string]any
		if err := json.Unmarshal(jout.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if !strings.Contains(text, `\u009d`) {
			t.Fatalf("hostile character neither escaped nor present: %q", text)
		}
	}
}

func TestFindingsScansAndDiffReportAmbiguousChronology(t *testing.T) {
	e, _ := findingsFixture(t)
	beforeXML := hostileScanXML("192.0.2.20", "1700000000", "OpenSSH", "")
	afterXML := strings.Replace(beforeXML, `portid="22"><state state="open"`, `portid="22"><state state="filtered"`, 1)
	ids := make([]string, 0, 2)
	for _, raw := range []string{beforeXML, afterXML} {
		result, err := findings.ImportNmap(context.Background(), e.Dir, strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, result.Evidence.SHA256)
	}
	previous := jsonOutput
	t.Cleanup(func() { jsonOutput = previous })
	cmd, out := commandIO("")
	cmd.Flags().String("engagement", e.Dir, "")
	jsonOutput = true
	if err := runFindingsScans(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var scans []findings.ScanListing
	if err := json.Unmarshal(out.Bytes(), &scans); err != nil || len(scans) != 2 || scans[0].Alias != "E1" {
		t.Fatalf("scan references: %s (%v)", out, err)
	}
	out.Reset()
	if err := runFindingsDiff(cmd, ids); err != nil {
		t.Fatal(err)
	}
	var diff findings.DiffResult
	if err := json.Unmarshal(out.Bytes(), &diff); err != nil {
		t.Fatal(err)
	}
	if diff.Chronology != "ambiguous" || len(diff.Warnings) == 0 || diff.Before.SHA256 != ids[0] ||
		diff.After.SHA256 != ids[1] || diff.Counts[findings.ChangeNotAccessible] != 1 {
		t.Fatalf("ambiguous diff: %s", out)
	}
	out.Reset()
	jsonOutput = false
	if err := runFindingsDiff(cmd, []string{ids[1], ids[0]}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "fechas de escaneo coinciden") || !strings.Contains(out.String(), "Nuevos abiertos: 1") {
		t.Fatalf("reverse comparison: %s", out)
	}
}

func TestFindingsAssetsKeepsConflictingObservations(t *testing.T) {
	e, _ := findingsFixture(t)
	openScan := hostileScanXML("192.0.2.20", "1700000000", "OpenSSH", "")
	filteredScan := strings.Replace(openScan, `portid="22"><state state="open"`, `portid="22"><state state="filtered"`, 1)
	importScan := func(raw string) string {
		t.Helper()
		result, err := findings.ImportNmap(context.Background(), e.Dir, strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return result.Evidence.SHA256
	}
	a, b := importScan(openScan), importScan(filteredScan)
	cmd, out := commandIO("")
	cmd.Flags().String("engagement", e.Dir, "")
	previous := jsonOutput
	t.Cleanup(func() { jsonOutput = previous })
	jsonOutput = true
	if err := runFindingsAssets(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var result findings.AssetsResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || len(result.Assets[0].OpenPorts) != 0 ||
		result.HostsWithIndeterminatePorts != 1 || result.HostsWithoutOpenPorts != 0 {
		t.Fatalf("unexpected inventory: %s", out)
	}
	ports := result.Assets[0].IndeterminatePorts
	if len(ports) != 1 || ports[0].Port != 22 || len(ports[0].Observations) != 2 {
		t.Fatalf("missing conflict: %s", out)
	}
	states := map[string]findings.StateClass{}
	for _, observation := range ports[0].Observations {
		states[observation.Evidence.SHA256] = observation.State
	}
	if states[a] != findings.ClassOpen || states[b] != findings.ClassFiltered {
		t.Fatalf("incorrect evidence references: %s", out)
	}
	out.Reset()
	jsonOutput = false
	if err := runFindingsAssets(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Estado indeterminado") || !strings.Contains(out.String(), a) || !strings.Contains(out.String(), b) {
		t.Fatalf("conflict absent from text output: %s", out)
	}
	importScan(strings.Replace(openScan, "1700000000", "1700000001", 1))
	resolved, err := findings.Assets(context.Background(), e.Dir)
	if err != nil || len(resolved.Assets) != 1 || resolved.HostsWithIndeterminatePorts != 0 ||
		len(resolved.Assets[0].OpenPorts) != 1 {
		t.Fatalf("later scan did not supersede both observations: %+v, %v", resolved, err)
	}
}
