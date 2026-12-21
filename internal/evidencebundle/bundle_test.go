package evidencebundle

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/recipes"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
)

func TestPortableExportAndTamperedMember(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"127.0.0.1"}}, "PRIVATE-AUTHORIZATION"); err != nil {
		t.Fatal(err)
	}
	xml := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/></host><runstats><finished exit="success"/></runstats></nmaprun>`
	scan, err := findings.ImportNmap(ctx, dir, strings.NewReader(xml))
	if err != nil {
		t.Fatal(err)
	}
	recipe := recipes.List()[0]
	summary, err := recipe.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pcap, err := workhistory.Save(ctx, dir, workhistory.Record{
		SourceName: "local.pcap", SourceSHA256: fmt.Sprintf("%x", sha256.Sum256(recipe.Sample())), Summary: summary,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := AddDeclaration(ctx, dir, "pcap", pcap.ID, Declaration{Origin: "receta local", Note: "captura sintética"}); err != nil {
		t.Fatal(err)
	}
	if err := AddDeclaration(ctx, dir, "pcap", pcap.ID, Declaration{Origin: "reemplazo"}); err == nil {
		t.Fatal("overwrote a declaration")
	}
	file := filepath.Join(t.TempDir(), "bundle.zip")
	manifest, err := Export(ctx, dir, file)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Items) != 2 || manifest.Items[0].SHA256 != scan.Evidence.SHA256 ||
		manifest.Items[1].OriginalIncluded || manifest.Items[1].SourceSHA256 != pcap.SourceSHA256 ||
		manifest.Items[1].Declaration == nil || manifest.Items[1].Declaration.Origin != "receta local" {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if _, err := Verify(ctx, file); err != nil {
		t.Fatal(err)
	}
	if _, err := Export(ctx, dir, file); err == nil {
		t.Fatal("overwrote an existing bundle")
	}
	original, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if len(original.File) != 3 {
		t.Fatal("unexpected files in bundle")
	}

	bad := filepath.Join(t.TempDir(), "altered.zip")
	out, err := os.Create(bad)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(out)
	for _, member := range original.File {
		r, err := member.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		if member.Name == manifest.Items[0].Path {
			data[0] ^= 1
		}
		if member.Name == manifestName && strings.Contains(string(data), "PRIVATE-AUTHORIZATION") {
			t.Fatal("export leaked authorization")
		}
		entry, err := writer.Create(member.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(ctx, bad); err == nil || !strings.Contains(err.Error(), "huella") {
		t.Fatalf("tampered bundle verification: %v", err)
	}
}
