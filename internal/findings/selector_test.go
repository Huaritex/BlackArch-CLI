package findings

import (
	"strings"
	"testing"
)

func TestResolveScanByPrefix(t *testing.T) {
	scan := func(hash string) ScanState { return ScanState{Evidence: Evidence{SHA256: hash}} }
	scans := []ScanState{scan("abcdef12" + strings.Repeat("0", 56)), scan("abcdef12" + strings.Repeat("1", 56))}
	if i, err := resolveScan(scans, "abcdef121"); err != nil || i != 1 {
		t.Fatalf("prefijo único: %d %v", i, err)
	}
	if _, err := resolveScan(scans, "abcdef12"); err == nil || !strings.Contains(err.Error(), "ambiguo") {
		t.Fatalf("prefijo ambiguo: %v", err)
	}
}
