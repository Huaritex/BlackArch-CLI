package findings

import (
	"testing"
	"time"
)

func TestChronologyUsesOnlyCaptureDates(t *testing.T) {
	first, second := time.Unix(100, 0), time.Unix(101, 0)
	captureA := ScanRef{Time: &first, TimeSource: "scan_time"}
	captureB := ScanRef{Time: &second, TimeSource: "scan_time"}
	importA := ScanRef{Time: &first, TimeSource: "imported_at"}
	importB := ScanRef{Time: &second, TimeSource: "imported_at"}
	for _, tc := range []struct {
		before, after ScanRef
		want          string
	}{
		{captureA, captureB, "ordered_by_scan_time"},
		{captureB, captureA, "reversed"},
		{captureA, captureA, "ambiguous"},
		{importA, importA, "ambiguous"},
		{importA, importB, "ambiguous"},
		{captureA, importB, "ambiguous"},
		{ScanRef{TimeSource: "unknown"}, captureA, "ambiguous"},
	} {
		status, warnings := chronology(tc.before, tc.after)
		if status != tc.want || (status == "ordered_by_scan_time") != (len(warnings) == 0) {
			t.Fatalf("chronology for %+v / %+v = %s %v", tc.before, tc.after, status, warnings)
		}
	}
}

func TestUndatedObservationRemainsCandidateRegardlessOfImportOrder(t *testing.T) {
	older, newer := time.Unix(100, 0), time.Unix(200, 0)
	scans := []ScanState{
		{Record: ScanRecord{ScanTime: &older}},
		{Record: ScanRecord{ScanTime: &newer}},
		{Record: ScanRecord{ImportedAt: &older}},
	}
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 2, 0}} {
		var current []assetObservation
		for _, index := range order {
			current = addAssetObservation(current, assetObservation{scan: index}, scans)
		}
		if len(current) != 2 || current[0].scan+current[1].scan != 3 {
			t.Fatalf("order %v produced %+v", order, current)
		}
	}
}
