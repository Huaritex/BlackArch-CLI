package cmd

import (
	"encoding/json"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReportScopeOutputAndJSON(t *testing.T) {
	root := t.TempDir()
	e, err := engagement.Create(filepath.Join(root, "lab"), engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}}, "lab owner authorization")
	if err != nil {
		t.Fatal(err)
	}
	xml := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port portid="443" protocol="tcp"><state state="open"/><service name="https"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`
	file := filepath.Join(root, "scan.xml")
	if err := os.WriteFile(file, []byte(xml), 0600); err != nil {
		t.Fatal(err)
	}
	c, out := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	c.Flags().String("output", "", "")
	jsonOutput = true
	defer func() { jsonOutput = false }()
	if err := runReport(c, []string{file}); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "443/tcp") {
		t.Fatal(out.String())
	}
	output := filepath.Join(root, "report.md")
	if err := c.Flags().Set("output", output); err != nil {
		t.Fatal(err)
	}
	if err := runReport(c, []string{file}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private report", info, err)
	}
	if err := runReport(c, []string{file}); err == nil {
		t.Fatal("overwrote report")
	}
	if err := c.Flags().Set("output", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(xml, "192.0.2.1", "198.51.100.1", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runReport(c, []string{file}); err == nil || out.Len() != 0 {
		t.Fatal("out of scope report succeeded", out.String())
	}
}

func TestReportConsolidatedReadOnlyAndOutputExclusive(t *testing.T) {
	e, file := findingsFixture(t)
	if _, err := findings.ImportNmap(t.Context(), e.Dir, strings.NewReader(findingsTestXML)); err != nil {
		t.Fatal(err)
	}
	before := findingsSnapshot(t, e.Dir)
	c, out := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	c.Flags().String("output", "", "")
	oldJSON := jsonOutput
	jsonOutput = true
	t.Cleanup(func() { jsonOutput = oldJSON })
	if err := runReport(c, nil); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Collection findings.Collection `json:"collection"`
		Markdown   string              `json:"markdown"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Collection.Findings) != 1 || !strings.Contains(result.Markdown, "443/tcp") || !strings.Contains(result.Markdown, result.Collection.Evidence[0].SHA256) {
		t.Fatalf("consolidated report = %s (%v)", out.String(), err)
	}
	if !reflect.DeepEqual(before, findingsSnapshot(t, e.Dir)) {
		t.Fatal("consolidated report wrote to engagement")
	}
	// Standalone XML reporting keeps its original contract: it doesn't import.
	if err := runReport(c, []string{file}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, findingsSnapshot(t, e.Dir)) {
		t.Fatal("standalone report imported evidence")
	}
	output := filepath.Join(filepath.Dir(e.Dir), "combined.md")
	if err := c.Flags().Set("output", output); err != nil {
		t.Fatal(err)
	}
	jsonOutput = false
	if err := runReport(c, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("report permissions: %v (%v)", info, err)
	}
	if err := runReport(c, nil); err == nil {
		t.Fatal("consolidated report overwrote existing output")
	}
	if !reflect.DeepEqual(before, findingsSnapshot(t, e.Dir)) {
		t.Fatal("report output changed engagement")
	}
}

func TestReportEmptyEngagementDoesNotImportXML(t *testing.T) {
	e, file := findingsFixture(t)
	before := findingsSnapshot(t, e.Dir)
	c, out := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	c.Flags().String("output", "", "")
	oldJSON := jsonOutput
	jsonOutput = false
	t.Cleanup(func() { jsonOutput = oldJSON })
	if err := runReport(c, nil); err != nil || !strings.Contains(out.String(), "Evidencias: 0") {
		t.Fatalf("empty report: %v, %s", err, out.String())
	}
	if err := runReport(c, []string{file}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, findingsSnapshot(t, e.Dir)) {
		t.Fatal("report wrote evidence to empty engagement")
	}
}
