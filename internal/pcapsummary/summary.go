// Package pcapsummary reads PCAP and PCAPNG capture metadata without replaying traffic.
package pcapsummary

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

type Header struct {
	Format              string `json:"format,omitempty"`
	LinkType            uint16 `json:"link_type"`
	SnapLength          uint32 `json:"snap_length"`
	TimestampResolution string `json:"timestamp_resolution"`
	order               binary.ByteOrder
}

// Coverage counts records classified by the supported headers. It does not
// validate payloads or establish that any application protocol was captured.
type Coverage struct {
	LinkTypeSupported bool              `json:"link_type_supported"`
	Classified        uint64            `json:"classified_packets"`
	Unclassified      uint64            `json:"unclassified_packets"`
	Reasons           map[string]uint64 `json:"unclassified_reasons"`
}

func (h Header) SupportsClassification() bool {
	switch h.LinkType {
	case 1, 12, 101, 113, 228, 229, 276:
		return true
	default:
		return false
	}
}

type Summary struct {
	Header
	Packets          uint64            `json:"packets"`
	CapturedBytes    uint64            `json:"captured_bytes"`
	OriginalBytes    uint64            `json:"original_bytes"`
	TruncatedPackets uint64            `json:"truncated_packets"`
	EarliestPacket   *time.Time        `json:"earliest_packet,omitempty"`
	LatestPacket     *time.Time        `json:"latest_packet,omitempty"`
	Protocols        map[string]uint64 `json:"protocols"`
	LinkTypes        []uint16          `json:"link_types,omitempty"`
	UntimedPackets   uint64            `json:"untimed_packets,omitempty"`
	Coverage         *Coverage         `json:"coverage,omitempty"`
}

func ReadHeader(r io.Reader) (Header, error) {
	var raw [24]byte
	if _, err := io.ReadFull(r, raw[:4]); err != nil {
		return Header{}, fmt.Errorf("cabecera PCAP incompleta: %w", err)
	}
	h := Header{Format: "pcap"}
	switch binary.BigEndian.Uint32(raw[:4]) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		h.order = binary.BigEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		h.order = binary.LittleEndian
	case 0x0a0d0d0a:
		ng := ngReader{r: io.MultiReader(bytes.NewReader(raw[:4]), r), ctx: context.Background()}
		if err := ng.block(true); err != nil {
			return Header{}, err
		}
		return Header{Format: "pcapng", TimestampResolution: "per_interface"}, nil
	default:
		return Header{}, errors.New("el archivo no es PCAP clásico")
	}
	h.TimestampResolution = "microseconds"
	if h.order.Uint32(raw[:4]) == 0xa1b23c4d {
		h.TimestampResolution = "nanoseconds"
	}
	if _, err := io.ReadFull(r, raw[4:]); err != nil {
		return Header{}, fmt.Errorf("cabecera PCAP incompleta: %w", err)
	}
	if h.order.Uint16(raw[4:]) != 2 || h.order.Uint16(raw[6:]) != 4 {
		return Header{}, errors.New("solo se admite PCAP versión 2.4")
	}
	h.SnapLength = h.order.Uint32(raw[16:])
	h.LinkType = uint16(h.order.Uint32(raw[20:]))
	if h.SnapLength == 0 {
		return Header{}, errors.New("snaplen inválido")
	}
	return h, nil
}

func Read(ctx context.Context, input io.Reader) (Summary, error) {
	r := bufio.NewReader(input)
	magic, err := r.Peek(4)
	if err == nil && binary.BigEndian.Uint32(magic) == ngSection {
		return readNG(ctx, r)
	}
	h, err := ReadHeader(r)
	if err != nil {
		return Summary{}, err
	}
	s := newSummary(h)
	scale, resolution := int64(1000), uint32(1_000_000)
	if h.TimestampResolution == "nanoseconds" {
		scale, resolution = 1, 1_000_000_000
	}
	var record [16]byte
	var prefix [512]byte
	for {
		if err := ctx.Err(); err != nil {
			return Summary{}, err
		}
		_, err := io.ReadFull(r, record[:])
		if errors.Is(err, io.EOF) {
			return s, nil
		}
		if err != nil {
			return Summary{}, fmt.Errorf("paquete %d: registro incompleto: %w", s.Packets+1, err)
		}
		sec, fraction := h.order.Uint32(record[:]), h.order.Uint32(record[4:])
		captured, original := h.order.Uint32(record[8:]), h.order.Uint32(record[12:])
		if captured > h.SnapLength || captured > original || fraction >= resolution {
			return Summary{}, fmt.Errorf("paquete %d: longitudes o marca de tiempo inválidas", s.Packets+1)
		}
		n := min(int64(captured), int64(len(prefix)))
		if _, err := io.ReadFull(r, prefix[:n]); err != nil {
			return Summary{}, fmt.Errorf("paquete %d: datos incompletos: %w", s.Packets+1, err)
		}
		remaining := int64(captured) - n
		for remaining > 0 {
			if err := ctx.Err(); err != nil {
				return Summary{}, err
			}
			skip := int(min(remaining, 64*1024))
			if _, err := r.Discard(skip); err != nil {
				return Summary{}, fmt.Errorf("paquete %d: datos incompletos: %w", s.Packets+1, err)
			}
			remaining -= int64(skip)
		}
		ts := time.Unix(int64(sec), int64(fraction)*scale).UTC()
		s.add(captured, original, h.LinkType, prefix[:n], &ts)
	}
}

func newSummary(h Header) Summary {
	return Summary{Header: h, Protocols: map[string]uint64{}, Coverage: &Coverage{
		LinkTypeSupported: h.SupportsClassification(), Reasons: map[string]uint64{},
	}}
}

func (s *Summary) add(captured, original uint32, linkType uint16, frame []byte, ts *time.Time) {
	if ts == nil {
		s.UntimedPackets++
	} else {
		if s.EarliestPacket == nil || ts.Before(*s.EarliestPacket) {
			s.EarliestPacket = ts
		}
		if s.LatestPacket == nil || ts.After(*s.LatestPacket) {
			s.LatestPacket = ts
		}
	}
	s.Packets++
	s.CapturedBytes += uint64(captured)
	s.OriginalBytes += uint64(original)
	if captured < original {
		s.TruncatedPackets++
	}
	label, reason := protocol(linkType, frame)
	s.Protocols[label]++
	if reason == "" {
		s.Coverage.Classified++
	} else {
		s.Coverage.Unclassified++
		s.Coverage.Reasons[reason]++
	}
}

func protocol(linkType uint16, packet []byte) (label, reason string) {
	var kind uint16
	var body []byte
	switch linkType {
	case 1, 113, 276:
		size, offset := 14, 12
		switch linkType {
		case 113:
			size, offset = 16, 14
		case 276:
			size, offset = 20, 0
		}
		if len(packet) < size {
			return "unknown", "incomplete_link_header"
		}
		kind, body = binary.BigEndian.Uint16(packet[offset:]), packet[size:]
	case 12, 101, 228, 229:
		if len(packet) == 0 {
			return "unknown", "incomplete_link_header"
		}
		body = packet
		switch packet[0] >> 4 {
		case 4:
			kind = 0x0800
		case 6:
			kind = 0x86dd
		default:
			return "unknown", "unsupported_raw_ip_version"
		}
		if (linkType == 228 && kind != 0x0800) || (linkType == 229 && kind != 0x86dd) {
			return "unknown", "unsupported_raw_ip_version"
		}
	default:
		return "link_type_unsupported", "link_type_unsupported"
	}
	for kind == 0x8100 || kind == 0x88a8 {
		if len(body) < 4 {
			return "unknown", "incomplete_link_header"
		}
		kind, body = binary.BigEndian.Uint16(body[2:]), body[4:]
	}
	switch kind {
	case 0x0806:
		return "arp", ""
	case 0x0800:
		if len(body) < 20 || body[0]>>4 != 4 || body[0]&15 < 5 || int(body[0]&15)*4 > len(body) {
			return "ipv4_unknown", "incomplete_or_invalid_ipv4_header"
		}
		return ipProtocol("ipv4", body[9])
	case 0x86dd:
		return ipv6Protocol(body)
	default:
		if linkType != 1 {
			return "link_other", "unsupported_ether_type"
		}
		return "ethernet_other", "unsupported_ether_type"
	}
}

func ipv6Protocol(body []byte) (string, string) {
	if len(body) < 40 || body[0]>>4 != 6 {
		return "ipv6_unknown", "incomplete_or_invalid_ipv6_header"
	}
	next := body[6]
	if size := int(binary.BigEndian.Uint16(body[4:])); size != 0 {
		body = body[:min(len(body), 40+size)]
	}
	body = body[40:]
	for {
		var size int
		switch next {
		case 50:
			return "ipv6_esp", ""
		case 59:
			return "ipv6_no_next_header", ""
		case 0, 43, 44, 51, 60, 135, 139, 140:
			if len(body) < 2 {
				return "ipv6_other", "incomplete_ipv6_extension"
			}
			switch next {
			case 44:
				size = 8
				if len(body) >= size && binary.BigEndian.Uint16(body[2:])&0xfff8 != 0 {
					// Non-initial fragments cannot contain a complete extension chain.
					switch body[0] {
					case 6, 17, 58:
						return ipProtocol("ipv6", body[0])
					default:
						return "ipv6_other", "non_initial_ipv6_fragment"
					}
				}
			case 51:
				size = (int(body[1]) + 2) * 4
				if size < 12 {
					return "ipv6_other", "incomplete_ipv6_extension"
				}
			default:
				size = (int(body[1]) + 1) * 8
			}
		default:
			return ipProtocol("ipv6", next)
		}
		if size > len(body) {
			return "ipv6_other", "incomplete_ipv6_extension"
		}
		next, body = body[0], body[size:]
	}
}

func ipProtocol(version string, id byte) (label, reason string) {
	switch {
	case id == 6:
		return version + "_tcp", ""
	case id == 17:
		return version + "_udp", ""
	case id == 89:
		return version + "_ospf", ""
	case id == 1 && version == "ipv4":
		return "ipv4_icmp", ""
	case id == 58 && version == "ipv6":
		return "ipv6_icmp", ""
	default:
		return version + "_other", "unsupported_ip_protocol"
	}
}
