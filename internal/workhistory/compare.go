package workhistory

import (
	"maps"
	"slices"

	"github.com/huaritex/blackarch-cli/internal/pcapsummary"
)

type Counts struct {
	Before uint64 `json:"before"`
	After  uint64 `json:"after"`
}

type Comparison struct {
	BeforeID            string            `json:"before_id"`
	AfterID             string            `json:"after_id"`
	SameSource          bool              `json:"same_source"`
	ComparableProtocols bool              `json:"comparable_protocols"`
	Packets             Counts            `json:"packets"`
	CapturedBytes       Counts            `json:"captured_bytes"`
	OriginalBytes       Counts            `json:"original_bytes"`
	TruncatedPackets    Counts            `json:"truncated_packets"`
	Protocols           map[string]Counts `json:"protocols"`
}

func Compare(before, after Entry) Comparison {
	a, b := before.Summary, after.Summary
	aLinks, bLinks := comparableLinks(a), comparableLinks(b)
	comparable := len(aLinks) > 0 && slices.Equal(aLinks, bLinks)
	out := Comparison{
		BeforeID: before.ID, AfterID: after.ID, SameSource: before.SourceSHA256 == after.SourceSHA256,
		ComparableProtocols: comparable,
		Packets:             Counts{a.Packets, b.Packets}, CapturedBytes: Counts{a.CapturedBytes, b.CapturedBytes},
		OriginalBytes: Counts{a.OriginalBytes, b.OriginalBytes}, TruncatedPackets: Counts{a.TruncatedPackets, b.TruncatedPackets},
		Protocols: map[string]Counts{},
	}
	if comparable {
		for name := range maps.Keys(a.Protocols) {
			out.Protocols[name] = Counts{a.Protocols[name], b.Protocols[name]}
		}
		for name := range maps.Keys(b.Protocols) {
			out.Protocols[name] = Counts{a.Protocols[name], b.Protocols[name]}
		}
	}
	return out
}

func comparableLinks(s pcapsummary.Summary) []uint16 {
	if s.Coverage != nil {
		if !s.Coverage.LinkTypeSupported {
			return nil
		}
	} else if s.LinkType != 1 {
		return nil
	}
	if s.Format == "pcapng" {
		return s.LinkTypes
	}
	return []uint16{s.LinkType}
}
