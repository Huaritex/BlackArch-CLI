package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/spf13/cobra"
)

const findingsTestXML = `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port portid="443" protocol="tcp"><state state="open"/><service name="https" product="Example server" version="1.0"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`

func findingsFixture(t *testing.T) (*engagement.Engagement, string) {
	t.Helper()
	root := t.TempDir()
	e, err := engagement.Create(filepath.Join(root, "lab"), engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}}, "Lab owner authorization")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "scan.xml")
	if err := os.WriteFile(file, []byte(findingsTestXML), 0600); err != nil {
		t.Fatal(err)
	}
	return e, file
}

func findingsSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		var content []byte
		if !entry.IsDir() {
			content, err = os.ReadFile(path)
			if err != nil {
				return err
			}
		}
		snapshot[path] = fmt.Sprintf("%s|%d|%s", info.Mode(), info.ModTime().UnixNano(), content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestFindingsImportIdempotentAndListJSON(t *testing.T) {
	e, file := findingsFixture(t)
	oldJSON := jsonOutput
	jsonOutput = true
	t.Cleanup(func() { jsonOutput = oldJSON })
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("BLACKARCH_AI_PROVIDER", "invalid-no-ai-should-run")
	c, out := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	if err := runFindingsImport(c, []string{file}); err != nil {
		t.Fatal(err)
	}
	var first findings.ImportResult
	if err := json.Unmarshal(out.Bytes(), &first); err != nil || !first.Created || first.Evidence.Observations != 1 || len(first.Evidence.Hosts) != 1 {
		t.Fatalf("import = %s (%v)", out.String(), err)
	}
	info, err := os.Stat(filepath.Join(e.Dir, first.Evidence.File))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("evidence permissions: %v (%v)", info, err)
	}
	out.Reset()
	if err := runFindingsImport(c, []string{file}); err != nil {
		t.Fatal(err)
	}
	var second findings.ImportResult
	if err := json.Unmarshal(out.Bytes(), &second); err != nil || second.Created || second.Evidence.SHA256 != first.Evidence.SHA256 {
		t.Fatalf("repeat import = %s (%v)", out.String(), err)
	}
	after, err := os.Stat(filepath.Join(e.Dir, first.Evidence.File))
	if err != nil || !after.ModTime().Equal(info.ModTime()) || after.Size() != info.Size() || after.Mode() != info.Mode() {
		t.Fatalf("idempotent import rewrote evidence: %v (%v)", after, err)
	}
	entries, err := os.ReadDir(filepath.Join(e.Dir, "evidence"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("idempotent import left duplicate files: %v (%v)", entries, err)
	}
	before := findingsSnapshot(t, e.Dir)
	out.Reset()
	if err := runFindingsList(c, nil); err != nil {
		t.Fatal(err)
	}
	var collection findings.Collection
	if err := json.Unmarshal(out.Bytes(), &collection); err != nil || len(collection.Evidence) != 1 || len(collection.Findings) != 1 {
		t.Fatalf("list = %s (%v)", out.String(), err)
	}
	if got := collection.Findings[0]; got.Host != "192.0.2.1" || got.Port != 443 || got.Protocol != "tcp" || len(got.Evidence) != 1 {
		t.Fatalf("observation = %+v", got)
	}
	if !reflect.DeepEqual(before, findingsSnapshot(t, e.Dir)) {
		t.Fatal("list changed engagement")
	}
}

func TestFindingsRejectsInvalidEvidenceWithoutWrites(t *testing.T) {
	for _, input := range []string{
		"not XML", strings.Replace(findingsTestXML, "192.0.2.1", "198.51.100.1", 1),
	} {
		e, file := findingsFixture(t)
		if err := os.WriteFile(file, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		before := findingsSnapshot(t, e.Dir)
		c, out := commandIO("")
		c.Flags().String("engagement", e.Dir, "")
		if err := runFindingsImport(c, []string{file}); err == nil || out.Len() != 0 {
			t.Fatalf("invalid import succeeded: %v, %s", err, out.String())
		}
		if !reflect.DeepEqual(before, findingsSnapshot(t, e.Dir)) {
			t.Fatal("invalid import changed engagement")
		}
	}
}

func TestFindingsRequiresEngagementAndHonorsCancellation(t *testing.T) {
	c, _ := commandIO("")
	c.Flags().String("engagement", "", "")
	if err := runFindingsImport(c, []string{"missing.xml"}); err == nil || !strings.Contains(err.Error(), "--engagement") {
		t.Fatalf("missing engagement: %v", err)
	}
	if err := runFindingsList(c, nil); err == nil {
		t.Fatal("list accepted missing engagement")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.SetContext(ctx)
	if err := runFindingsImport(c, []string{"missing.xml"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled import error = %v", err)
	}
}

func TestEvidenceSourceRejectsFIFOAndSymlinkWithoutBlocking(t *testing.T) {
	e, file := findingsFixture(t)
	fifo := filepath.Join(filepath.Dir(e.Dir), "scan.fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(e.Dir), "scan.link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, link, e.Dir} {
		for _, run := range []func(*cobra.Command, []string) error{runFindingsImport, runReport} {
			c, out := commandIO("")
			c.Flags().String("engagement", e.Dir, "")
			c.Flags().String("output", "", "")
			finished := make(chan error, 1)
			go func() { finished <- run(c, []string{path}) }()
			select {
			case err := <-finished:
				if err == nil || out.Len() != 0 {
					t.Fatalf("accepted non-regular source %s: %v, %s", path, err, out.String())
				}
			case <-time.After(time.Second):
				t.Fatalf("blocked opening non-regular source %s", path)
			}
		}
	}
}

func TestFindingsListNeutralizesServiceControls(t *testing.T) {
	oldJSON := jsonOutput
	jsonOutput = false
	t.Cleanup(func() { jsonOutput = oldJSON })
	e, file := findingsFixture(t)
	data := strings.Replace(findingsTestXML, `name="https"`, "name=\"https\u009b31m\"", 1)
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	c, out := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	if err := runFindingsImport(c, []string{file}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runFindingsList(c, nil); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(out.String(), '\u009b') || !strings.Contains(out.String(), "https") {
		t.Fatalf("unsafe service output: %q", out.String())
	}
}
