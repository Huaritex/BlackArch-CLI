package findings

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
)

func archiveFixture(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "assessment")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}}, "lab authorization"); err != nil {
		t.Fatal(err)
	}
	return dir
}
func archiveXML(ip, product, version string) string {
	return fmt.Sprintf(`<nmaprun scanner="nmap"><host><status state="up"/><address addr="%s" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="%s" version="%s"/></port><port protocol="tcp" portid="23"><state state="closed"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`, ip, product, version)
}
func importSource(t *testing.T, dir, source string) ImportResult {
	t.Helper()
	result, err := ImportNmap(context.Background(), dir, strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestArchiveEmptyListIsReadOnly(t *testing.T) {
	dir := archiveFixture(t)
	collection, err := List(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if collection.Evidence == nil || collection.Findings == nil || len(collection.Evidence) != 0 || len(collection.Findings) != 0 {
		t.Fatal(collection)
	}
	if _, err := os.Lstat(filepath.Join(dir, "evidence")); !os.IsNotExist(err) {
		t.Fatal("listing created evidence directory")
	}
}

func TestArchiveImportIdempotenceExactBytesAndPermissions(t *testing.T) {
	dir := archiveFixture(t)
	source := archiveXML("192.0.2.1", "OpenSSH", "1")
	first := importSource(t, dir, source)
	if !first.Created || first.Evidence.SHA256 != digest([]byte(source)) || first.Evidence.Observations != 1 || !reflect.DeepEqual(first.Evidence.Hosts, []string{"192.0.2.1"}) {
		t.Fatal(first)
	}
	path := filepath.Join(dir, first.Evidence.File)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	second := importSource(t, dir, source)
	if second.Created || !reflect.DeepEqual(first.Evidence, second.Evidence) {
		t.Fatalf("duplicate: %+v %+v", first, second)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !before.ModTime().Equal(after.ModTime()) || !os.SameFile(before, after) {
		t.Fatal("idempotent import replaced source")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != source {
		t.Fatalf("modified bytes: %v", err)
	}
	if after.Mode().Perm() != 0600 {
		t.Fatal(after.Mode())
	}
	directory, err := os.Stat(filepath.Join(dir, "evidence"))
	if err != nil || directory.Mode().Perm() != 0700 {
		t.Fatalf("directory mode: %v %v", directory, err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "evidence"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("leftover temporary/lock: %v %v", entries, err)
	}
}

func TestArchiveDeduplicatesEndpointsAndPreservesServiceSources(t *testing.T) {
	dir := archiveFixture(t)
	first := importSource(t, dir, archiveXML("192.0.2.1", "OpenSSH", "1"))
	second := importSource(t, dir, archiveXML("192.0.2.1", "OpenSSH", "2"))
	third := importSource(t, dir, archiveXML("192.0.2.1", "OpenSSH", "1")+"\n")
	collection, err := List(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(collection.Evidence) != 3 || len(collection.Findings) != 1 {
		t.Fatal(collection)
	}
	finding := collection.Findings[0]
	if finding.Host != "192.0.2.1" || finding.Protocol != "tcp" || finding.Port != 22 || len(finding.Services) != 2 || len(finding.Evidence) != 3 {
		t.Fatal(finding)
	}
	expected := sortedKeys(map[string]bool{first.Evidence.SHA256: true, third.Evidence.SHA256: true})
	if finding.Services[0].Version != "1" || !reflect.DeepEqual(finding.Services[0].Evidence, expected) {
		t.Fatal(finding.Services)
	}
	if finding.Services[1].Version != "2" || !reflect.DeepEqual(finding.Services[1].Evidence, []string{second.Evidence.SHA256}) {
		t.Fatal(finding.Services)
	}
	again, err := List(context.Background(), dir)
	if err != nil || !reflect.DeepEqual(collection, again) {
		t.Fatalf("unstable collection: %v", err)
	}
}

func TestArchiveConcurrentImportPublishesOneCompleteSource(t *testing.T) {
	dir := archiveFixture(t)
	source := archiveXML("192.0.2.1", "OpenSSH", "1")
	var created atomic.Int32
	var group sync.WaitGroup
	failures := make(chan error, 8)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			result, err := ImportNmap(ctx, dir, strings.NewReader(source))
			if err != nil {
				failures <- err
				return
			}
			if result.Created {
				created.Add(1)
			}
		}()
	}
	group.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if created.Load() != 1 {
		t.Fatalf("created %d copies", created.Load())
	}
	collection, err := List(ctx, dir)
	if err != nil || len(collection.Evidence) != 1 {
		t.Fatalf("partial collection: %+v %v", collection, err)
	}
}

func TestArchiveRejectsMalformedAndOutOfScopeWithoutPublication(t *testing.T) {
	for _, source := range []string{"not XML", archiveXML("198.51.100.1", "OpenSSH", "1"), strings.Replace(archiveXML("192.0.2.1", "OpenSSH", "1"), `exit="success"`, `exit="error"`, 1)} {
		dir := archiveFixture(t)
		if _, err := ImportNmap(context.Background(), dir, strings.NewReader(source)); err == nil {
			t.Fatal("invalid evidence accepted")
		}
		if _, err := os.Lstat(filepath.Join(dir, "evidence")); !os.IsNotExist(err) {
			t.Fatal("invalid import wrote archive")
		}
	}
}

func TestArchiveRejectsTamperPermissionsAndChangedScope(t *testing.T) {
	t.Run("corruption", func(t *testing.T) {
		dir := archiveFixture(t)
		result := importSource(t, dir, archiveXML("192.0.2.1", "OpenSSH", "1"))
		if err := os.WriteFile(filepath.Join(dir, result.Evidence.File), []byte(archiveXML("192.0.2.2", "OpenSSH", "1")), 0600); err != nil {
			t.Fatal(err)
		}
		if collection, err := List(context.Background(), dir); err == nil || len(collection.Evidence) != 0 {
			t.Fatalf("corruption accepted: %v", err)
		}
		if _, err := ImportNmap(context.Background(), dir, strings.NewReader(archiveXML("192.0.2.1", "OpenSSH", "1"))); err == nil {
			t.Fatal("corrupt EEXIST accepted")
		}
	})
	t.Run("public file", func(t *testing.T) {
		dir := archiveFixture(t)
		result := importSource(t, dir, archiveXML("192.0.2.1", "OpenSSH", "1"))
		if err := os.Chmod(filepath.Join(dir, result.Evidence.File), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := List(context.Background(), dir); err == nil {
			t.Fatal("public evidence accepted")
		}
	})
	t.Run("scope narrowing", func(t *testing.T) {
		dir := archiveFixture(t)
		importSource(t, dir, archiveXML("192.0.2.1", "OpenSSH", "1"))
		if err := os.WriteFile(filepath.Join(dir, "scope.json"), []byte(`{"version":1,"targets":["192.0.2.2"]}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := List(context.Background(), dir); err == nil {
			t.Fatal("old scope used")
		}
	})
	t.Run("authorization removed", func(t *testing.T) {
		dir := archiveFixture(t)
		importSource(t, dir, archiveXML("192.0.2.1", "OpenSSH", "1"))
		if err := os.WriteFile(filepath.Join(dir, "AUTHORIZATION.md"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := List(context.Background(), dir); err == nil {
			t.Fatal("unauthorized archive accepted")
		}
	})
}

func TestArchiveRejectsSymlinksSpecialFilesAndPublicDirectory(t *testing.T) {
	for _, kind := range []string{"directory symlink", "file symlink", "FIFO", "public directory", "unknown file", "lock symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := archiveFixture(t)
			archive := filepath.Join(dir, "evidence")
			source := archiveXML("192.0.2.1", "OpenSSH", "1")
			name := digest([]byte(source)) + ".xml"
			if kind == "directory symlink" {
				if err := os.Symlink(t.TempDir(), archive); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(archive, 0700); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "file symlink":
					outside := filepath.Join(t.TempDir(), "source.xml")
					if err := os.WriteFile(outside, []byte(source), 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outside, filepath.Join(archive, name)); err != nil {
						t.Fatal(err)
					}
				case "FIFO":
					if err := syscall.Mkfifo(filepath.Join(archive, name), 0600); err != nil {
						t.Fatal(err)
					}
				case "public directory":
					if err := os.Chmod(archive, 0755); err != nil {
						t.Fatal(err)
					}
				case "unknown file":
					if err := os.WriteFile(filepath.Join(archive, "manual.xml"), []byte(source), 0600); err != nil {
						t.Fatal(err)
					}
				case "lock symlink":
					if err := os.Symlink(filepath.Join(t.TempDir(), "outside"), filepath.Join(archive, ".import.lock")); err != nil {
						t.Fatal(err)
					}
				}
			}
			done := make(chan error, 1)
			go func() { _, err := List(context.Background(), dir); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unsafe archive accepted")
				}
			case <-time.After(time.Second):
				t.Fatal("special file blocked archive reader")
			}
			if _, err := ImportNmap(context.Background(), dir, strings.NewReader(source)); err == nil {
				t.Fatal("unsafe existing archive accepted")
			}
		})
	}
}

type archiveHookReader struct {
	source io.Reader
	hook   func()
	once   sync.Once
}

func (r *archiveHookReader) Read(buffer []byte) (int, error) {
	r.once.Do(r.hook)
	return r.source.Read(buffer)
}

type noProgressReader struct{}

func (noProgressReader) Read([]byte) (int, error) { return 0, nil }

func TestArchiveCancellationBoundsAndPrepublicationScopeCheck(t *testing.T) {
	dir := archiveFixture(t)
	source := archiveXML("192.0.2.1", "OpenSSH", "1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ImportNmap(ctx, dir, strings.NewReader(source)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := List(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	reader := &archiveHookReader{source: strings.NewReader(source), hook: cancel}
	if _, err := ImportNmap(ctx, dir, reader); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := readArchiveBytes(context.Background(), noProgressReader{}); !errors.Is(err, io.ErrNoProgress) {
		t.Fatal(err)
	}
	if _, err := ImportNmap(context.Background(), dir, bytes.NewReader(bytes.Repeat([]byte("x"), MaxXMLBytes+1))); err == nil {
		t.Fatal("oversized input accepted")
	}
	reader = &archiveHookReader{source: strings.NewReader(source), hook: func() {
		if err := os.WriteFile(filepath.Join(dir, "scope.json"), []byte(`{"version":1,"targets":["192.0.2.2"]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}}
	if _, err := ImportNmap(context.Background(), dir, reader); err == nil {
		t.Fatal("scope change during import accepted")
	}
	entries, err := os.ReadDir(filepath.Join(dir, "evidence"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("published despite scope change: %v", entries)
	}
}

func TestArchiveEvidenceCountLimitPreservesExistingCollection(t *testing.T) {
	dir := archiveFixture(t)
	archive := filepath.Join(dir, "evidence")
	if err := os.Mkdir(archive, 0700); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < MaxEvidenceFiles; index++ {
		source := archiveXML("192.0.2.1", "OpenSSH", "1") + fmt.Sprintf("<!--%d-->", index)
		if err := os.WriteFile(filepath.Join(archive, digest([]byte(source))+".xml"), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	source := archiveXML("192.0.2.1", "OpenSSH", "2")
	if _, err := ImportNmap(context.Background(), dir, strings.NewReader(source)); err == nil {
		t.Fatal("evidence count cap bypassed")
	}
	collection, err := List(context.Background(), dir)
	if err != nil || len(collection.Evidence) != MaxEvidenceFiles {
		t.Fatalf("damaged existing collection: %d %v", len(collection.Evidence), err)
	}
	if _, err := os.Lstat(filepath.Join(archive, digest([]byte(source))+".xml")); !os.IsNotExist(err) {
		t.Fatal("overflow source was published")
	}
}

func TestArchiveDeduplicatesRepeatedElementsBeforeExpansion(t *testing.T) {
	dir := archiveFixture(t)
	source := `<nmaprun scanner="nmap"><host><status state="up"/>` + strings.Repeat(`<address addr="192.0.2.1" addrtype="ipv4"/>`, 10000) + `<ports>` + strings.Repeat(`<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" version="1"/></port>`, 10000) + `</ports></host><runstats><finished exit="success"/></runstats></nmaprun>`
	result := importSource(t, dir, source)
	if result.Evidence.Observations != 1 || len(result.Evidence.Hosts) != 1 {
		t.Fatal(result)
	}
	collection, err := List(context.Background(), dir)
	if err != nil || len(collection.Findings) != 1 || len(collection.Findings[0].Services) != 1 {
		t.Fatalf("unexpected normalization: %v", err)
	}
}

func versionEvidence(start, count int) string {
	var source strings.Builder
	source.WriteString(`<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>`)
	for index := start; index < start+count; index++ {
		fmt.Fprintf(&source, `<port protocol="tcp" portid="443"><state state="open"/><service name="https" version="%d"/></port>`, index)
	}
	source.WriteString(`</ports></host><runstats><finished exit="success"/></runstats></nmaprun>`)
	return source.String()
}

func TestArchiveCombinedObservationLimitRejectsBeforePublishing(t *testing.T) {
	dir := archiveFixture(t)
	first := importSource(t, dir, versionEvidence(0, 60000))
	source := versionEvidence(60000, 60000)
	if _, err := ImportNmap(context.Background(), dir, strings.NewReader(source)); err == nil {
		t.Fatal("combined observation cap bypassed")
	}
	collection, err := List(context.Background(), dir)
	if err != nil || len(collection.Evidence) != 1 || collection.Evidence[0].SHA256 != first.Evidence.SHA256 || len(collection.Findings) != 1 || len(collection.Findings[0].Services) != 60000 {
		t.Fatalf("damaged collection after rejection: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "evidence", digest([]byte(source))+".xml")); !os.IsNotExist(err) {
		t.Fatal("overflow source published")
	}
}
