package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
)

func TestTimelineNumbersFiltersAndTrims(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	// Una línea previa a la cadena, sin hora ni seq.
	if err := os.WriteFile(path, []byte(`{"run_id":"old","status":"success"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	log, err := auditlog.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []Event{{RunID: "r1", Status: "started"}, {RunID: "r2", Status: "failed", Error: "boom", Command: []string{"nmap"}}} {
		if err := log.Append(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	_, all, err := Timeline(path, "", 0)
	if err != nil || len(all) != 3 || all[0].Seq != 1 || all[0].Time != nil || all[2].Seq != 3 || all[2].Error != "boom" {
		t.Fatalf("%+v %v", all, err)
	}
	if _, got, err := Timeline(path, "r1", 0); err != nil || len(got) != 1 || got[0].Seq != 2 {
		t.Fatalf("filtro: %+v %v", got, err)
	}
	if _, got, err := Timeline(path, "", 1); err != nil || len(got) != 1 || got[0].RunID != "r2" {
		t.Fatalf("last: %+v %v", got, err)
	}
	if _, _, err := Timeline(path, "", -1); err == nil {
		t.Fatal("last negativo debe fallar")
	}
}
