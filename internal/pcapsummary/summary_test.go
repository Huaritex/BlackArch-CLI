package pcapsummary

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
)

func capture(order binary.ByteOrder, magic uint32) []byte {
	var header [24]byte
	order.PutUint32(header[:], magic)
	order.PutUint16(header[4:], 2)
	order.PutUint16(header[6:], 4)
	order.PutUint32(header[16:], 65535)
	order.PutUint32(header[20:], 1)
	var record [16]byte
	order.PutUint32(record[:], 20)
	order.PutUint32(record[4:], 100)
	order.PutUint32(record[8:], 64)
	order.PutUint32(record[12:], 128)
	var packet [64]byte
	packet[12], packet[13] = 0x08, 0x00
	packet[14], packet[23] = 0x45, 6
	return append(append(header[:], record[:]...), packet[:]...)
}

func TestReadPCAP(t *testing.T) {
	for _, tc := range []struct {
		order binary.ByteOrder
		magic uint32
		ns    int
	}{
		{binary.BigEndian, 0xa1b2c3d4, 100_000},
		{binary.LittleEndian, 0xa1b23c4d, 100},
	} {
		data := capture(tc.order, tc.magic)
		result, err := Read(context.Background(), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if result.Packets != 1 || result.Protocols["ipv4_tcp"] != 1 ||
			result.CapturedBytes != 64 || result.OriginalBytes != 128 || result.TruncatedPackets != 1 ||
			result.EarliestPacket == nil || result.EarliestPacket.Nanosecond() != tc.ns {
			t.Fatalf("incorrect capture summary: %+v", result)
		}
		if result, err := Read(context.Background(), bytes.NewReader(data[:len(data)-1])); err == nil || result.Packets != 0 {
			t.Fatalf("truncated capture returned output: %+v %v", result, err)
		}
	}
}

func TestRejectIncompleteSectionAndInvalidLength(t *testing.T) {
	if _, err := ReadHeader(strings.NewReader("\x0a\x0d\x0d\x0a")); err == nil || !strings.Contains(err.Error(), "PCAPNG") {
		t.Fatalf("expected PCAPNG diagnostic: %v", err)
	}
	data := capture(binary.LittleEndian, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(data[32:], 1<<20)
	if _, err := Read(context.Background(), bytes.NewReader(data)); err == nil {
		t.Fatal("accepted impossible capture length")
	}
}

func TestClassificationCoverage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		linkType uint32
		ipv6     bool
		reason   string
		label    string
	}{
		{"Ethernet", 1, false, "", "ipv4_tcp"},
		{"RAW", 101, false, "", "ipv4_tcp"},
		{"SLL", 113, false, "", "ipv4_tcp"},
		{"SLL2", 276, false, "", "ipv4_tcp"},
		{"IPv6 extension", 1, true, "", "ipv6_udp"},
		{"unsupported link", 147, false, "link_type_unsupported", "link_type_unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := capture(binary.LittleEndian, 0xa1b2c3d4)
			binary.LittleEndian.PutUint32(data[20:], tc.linkType)
			if tc.ipv6 {
				data[52], data[53], data[54], data[60], data[94] = 0x86, 0xdd, 0x60, 44, 17
			} else {
				switch tc.linkType {
				case 101:
					copy(data[40:], data[54:])
				case 113:
					copy(data[56:], data[54:])
					data[54], data[55] = 8, 0
				case 276:
					copy(data[60:], data[54:])
					data[40], data[41] = 8, 0
				}
			}
			got, err := Read(context.Background(), bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			c := got.Coverage
			if got.Packets != 1 || got.CapturedBytes != 64 || got.Protocols[tc.label] != 1 ||
				c == nil || c.LinkTypeSupported != (tc.linkType != 147) || c.Classified+c.Unclassified != got.Packets {
				t.Fatalf("incorrect summary: %+v, coverage %+v", got, c)
			}
			if tc.reason == "" && (c.Classified != 1 || len(c.Reasons) != 0) ||
				tc.reason != "" && (c.Unclassified != 1 || c.Reasons[tc.reason] != 1) {
				t.Fatalf("incorrect breakdown: %+v", c)
			}
		})
	}
}
