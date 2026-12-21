package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func statePort(number int, state, product string) string {
	return fmt.Sprintf(`<port protocol="tcp" portid="%d"><state state="%s"/><service name="svc" product="%s" version="1"/></port>`, number, state, product)
}

func scanXML(ip string, scanTime string, ports ...string) string {
	finished := `<finished exit="success"/>`
	if scanTime != "" {
		finished = fmt.Sprintf(`<finished time="%s" exit="success"/>`, scanTime)
	}
	return `<nmaprun scanner="nmap"><host><status state="up"/><address addr="` + ip + `" addrtype="ipv4"/><ports>` +
		strings.Join(ports, "") + `</ports></host><runstats>` + finished + `</runstats></nmaprun>`
}

func TestClassifyPortStateMapsEveryNmapStateAndRejectsOthers(t *testing.T) {
	cases := map[string]StateClass{
		"open": ClassOpen, "closed": ClassClosed, "filtered": ClassFiltered,
		"open|filtered": ClassAmbiguous, "closed|filtered": ClassAmbiguous, "unfiltered": ClassAmbiguous,
	}
	for raw, want := range cases {
		got, err := classifyPortState(raw)
		if err != nil || got != want {
			t.Fatalf("%q: %v %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "unknown", "OPEN", "open|closed "} {
		if _, err := classifyPortState(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestScanTimeComesFromRunstatsOrIsMarkedImported(t *testing.T) {
	dir := archiveFixture(t)
	withTime := scanXML("192.0.2.1", "1700000000", statePort(22, "open", "A"))
	importSource(t, dir, withTime)
	importSource(t, dir, scanXML("192.0.2.2", "", statePort(22, "open", "B")))
	scans, err := ListScans(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 2 {
		t.Fatal(len(scans))
	}
	for _, scan := range scans {
		if !scan.HasState || scan.Record.ImportedAt == nil {
			t.Fatalf("missing state or import time: %+v", scan.Record)
		}
		if scan.Evidence.SHA256 == digest([]byte(withTime)) {
			if scan.Record.ScanTime == nil || scan.Record.ScanTime.Unix() != 1700000000 {
				t.Fatalf("scan time not taken from runstats: %+v", scan.Record.ScanTime)
			}
		} else if scan.Record.ScanTime != nil {
			t.Fatal("invented scan time for XML without runstats time")
		}
	}
}

func TestInvalidScanTimeRejectedWithoutPublication(t *testing.T) {
	dir := archiveFixture(t)
	bad := scanXML("192.0.2.1", "yesterday", statePort(22, "open", "A"))
	if _, err := ImportNmap(context.Background(), dir, strings.NewReader(bad)); err == nil {
		t.Fatal("invalid runstats time accepted")
	}
	if _, err := os.Lstat(filepath.Join(dir, "evidence")); !os.IsNotExist(err) {
		t.Fatal("invalid scan time published evidence")
	}
}

func TestUnknownPortStateRejectsImportWithoutPublication(t *testing.T) {
	dir := archiveFixture(t)
	bogus := scanXML("192.0.2.1", "", statePort(22, "maybe", "A"))
	if _, err := ImportNmap(context.Background(), dir, strings.NewReader(bogus)); err == nil {
		t.Fatal("unknown state accepted")
	}
	if _, err := os.Lstat(filepath.Join(dir, "evidence")); !os.IsNotExist(err) {
		t.Fatal("rejected state published evidence")
	}
}

func TestConflictingStatesForSameEndpointRejected(t *testing.T) {
	dir := archiveFixture(t)
	source := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>` +
		statePort(22, "open", "A") + statePort(22, "filtered", "A") + `</ports></host><runstats><finished exit="success"/></runstats></nmaprun>`
	if _, err := ImportNmap(context.Background(), dir, strings.NewReader(source)); err == nil {
		t.Fatal("conflicting states for one endpoint accepted")
	}
}

func TestDiffClassifiesTransitionsAndLabelsOpenToFiltered(t *testing.T) {
	dir := archiveFixture(t)
	before := importSource(t, dir, scanXML("192.0.2.1", "1700000000",
		statePort(22, "open", "OpenSSH"), statePort(80, "open", "nginx"), statePort(443, "open", "tls"), statePort(3306, "filtered", "")))
	after := importSource(t, dir, scanXML("192.0.2.1", "1700086400",
		statePort(22, "open", "Dropbear"), statePort(80, "filtered", "nginx"), statePort(443, "closed", ""), statePort(3306, "open|filtered", ""), statePort(8080, "open", "new")))
	result, err := Diff(context.Background(), dir, before.Evidence.SHA256[:12], after.Evidence.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{ChangeService: 1, ChangeNotAccessible: 1, ChangeClosed: 1, ChangeOther: 1, ChangeNewOpen: 1}
	for change, count := range want {
		if result.Counts[change] != count {
			t.Fatalf("%s: got %d want %d (%+v)", change, result.Counts[change], count, result.Counts)
		}
	}
	if len(result.Entries) != 5 || result.Unchanged != 0 {
		t.Fatalf("entries=%d unchanged=%d", len(result.Entries), result.Unchanged)
	}
	if result.Before.TimeSource != "scan_time" || result.After.Time == nil {
		t.Fatalf("scan dates lost: %+v %+v", result.Before, result.After)
	}
}

func TestDiffUnchangedAndSelectorErrors(t *testing.T) {
	dir := archiveFixture(t)
	first := importSource(t, dir, scanXML("192.0.2.1", "", statePort(22, "open", "A")))
	second := importSource(t, dir, scanXML("192.0.2.1", "", statePort(22, "open", "A"), statePort(23, "closed", "")))
	result, err := Diff(context.Background(), dir, "E1", "E2")
	if err != nil {
		t.Fatal(err)
	}
	if result.Unchanged != 1 || len(result.Entries) != 1 || result.Entries[0].Change != ChangeOther {
		t.Fatalf("unexpected: %+v", result)
	}
	if _, err := Diff(context.Background(), dir, first.Evidence.SHA256, first.Evidence.SHA256); err == nil {
		t.Fatal("same scan compared")
	}
	if _, err := Diff(context.Background(), dir, "E9", second.Evidence.SHA256); err == nil {
		t.Fatal("out-of-range index accepted")
	}
	if _, err := Diff(context.Background(), dir, "abc", second.Evidence.SHA256); err == nil {
		t.Fatal("short prefix accepted")
	}
}

func TestLegacyArchiveHasUnknownStateAndIsNeverClosed(t *testing.T) {
	dir := archiveFixture(t)
	legacy := scanXML("192.0.2.1", "", statePort(22, "open", "A"))
	modern := importSource(t, dir, scanXML("192.0.2.1", "", statePort(22, "closed", "A")))
	// Write the legacy evidence the way the previous importer did: XML only.
	evidence := filepath.Join(dir, "evidence")
	if err := os.WriteFile(filepath.Join(evidence, digest([]byte(legacy))+".xml"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, stateIndexName)); err != nil {
		t.Fatal(err)
	}
	scans, err := ListScans(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, scan := range scans {
		if scan.HasState {
			t.Fatal("legacy scan reported with state")
		}
	}
	if _, err := Diff(context.Background(), dir, digest([]byte(legacy))[:12], modern.Evidence.SHA256); err == nil || !strings.Contains(err.Error(), "sin estado completo") {
		t.Fatalf("legacy scan compared: %v", err)
	}
	assets, err := Assets(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if assets.SkippedLegacy != 2 || len(assets.Assets) != 0 {
		t.Fatalf("legacy scan contributed to assets: %+v", assets)
	}
	if _, err := List(context.Background(), dir); err != nil {
		t.Fatalf("legacy list broken: %v", err)
	}
}

func TestReimportBackfillsLegacyStateWithUnknownImportTime(t *testing.T) {
	dir := archiveFixture(t)
	source := scanXML("192.0.2.1", "1700000000", statePort(22, "open", "A"))
	if err := os.MkdirAll(filepath.Join(dir, "evidence"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "evidence", digest([]byte(source))+".xml"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	result := importSource(t, dir, source)
	if result.Created {
		t.Fatal("duplicate reported as created")
	}
	scans, err := ListScans(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 1 || !scans[0].HasState || scans[0].Record.ImportedAt != nil || scans[0].Record.ScanTime == nil {
		t.Fatalf("backfill wrong: %+v", scans)
	}
}

func TestTamperedStateIndexRejectsArchive(t *testing.T) {
	dir := archiveFixture(t)
	importSource(t, dir, scanXML("192.0.2.1", "1700000000", statePort(22, "open", "A")))
	path := filepath.Join(dir, stateIndexName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var index map[string]any
	if err := json.Unmarshal(data, &index); err != nil {
		t.Fatal(err)
	}
	index["scans"].([]any)[0].(map[string]any)["ports"].([]any)[0].(map[string]any)["state"] = "closed"
	tampered, _ := json.Marshal(index)
	if err := os.WriteFile(path, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := List(context.Background(), dir); err == nil {
		t.Fatal("tampered state index accepted")
	}
	if _, err := ListScans(context.Background(), dir); err == nil {
		t.Fatal("tampered state index accepted by scans")
	}
}

func TestOrphanStateRecordRejectsArchive(t *testing.T) {
	dir := archiveFixture(t)
	imported := importSource(t, dir, scanXML("192.0.2.1", "", statePort(22, "open", "A")))
	if err := os.Remove(filepath.Join(dir, imported.Evidence.File)); err != nil {
		t.Fatal(err)
	}
	if _, err := List(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "sin evidencia") {
		t.Fatalf("orphan state accepted: %v", err)
	}
}

func TestAssetsUseLatestObservationAndKeepControlsOut(t *testing.T) {
	dir := archiveFixture(t)
	importSource(t, dir, scanXML("192.0.2.1", "1700000000", statePort(22, "open", "old"), statePort(80, "open", "web")))
	importSource(t, dir, scanXML("192.0.2.1", "1700086400", statePort(22, "open", "new\u009d52;c;SGVsbG8=\u009c"), statePort(80, "closed", "web")))
	assets, err := Assets(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets.Assets) != 1 {
		t.Fatalf("assets: %+v", assets)
	}
	asset := assets.Assets[0]
	if len(asset.OpenPorts) != 1 || asset.OpenPorts[0].Port != 22 {
		t.Fatalf("latest open ports wrong: %+v", asset.OpenPorts)
	}
	if asset.LastSeen.Time == nil || asset.LastSeen.Time.Unix() != 1700086400 {
		t.Fatalf("last seen wrong: %+v", asset.LastSeen)
	}
	if !strings.Contains(asset.OpenPorts[0].Services[0].Product, "\u009d") {
		t.Fatal("raw value must reach JSON unchanged, sanitization happens at output")
	}
}

func TestEvidenceCountLimitAppliesToDiff(t *testing.T) {
	dir := archiveFixture(t)
	if err := os.Mkdir(filepath.Join(dir, "evidence"), 0700); err != nil {
		t.Fatal(err)
	}
	for index := 0; index <= MaxEvidenceFiles; index++ {
		source := scanXML("192.0.2.1", "", statePort(22, "open", "A")) + fmt.Sprintf("<!--%d-->", index)
		if err := os.WriteFile(filepath.Join(dir, "evidence", digest([]byte(source))+".xml"), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Diff(context.Background(), dir, "E1", "E2"); err == nil || !strings.Contains(err.Error(), "límite") {
		t.Fatalf("evidence limit not enforced: %v", err)
	}
}
