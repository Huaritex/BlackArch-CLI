package pcapsummary

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
)

func ngBlock(order binary.ByteOrder, kind uint32, payload []byte) []byte {
	size := uint32(12 + aligned4(uint32(len(payload))))
	data := make([]byte, size)
	order.PutUint32(data, kind)
	order.PutUint32(data[4:], size)
	copy(data[8:], payload)
	order.PutUint32(data[size-4:], size)
	return data
}

func ngFixture(order binary.ByteOrder, link uint16, frame []byte) []byte {
	shb := make([]byte, 16)
	order.PutUint32(shb, 0x1a2b3c4d)
	order.PutUint16(shb[4:], 1)
	order.PutUint64(shb[8:], ^uint64(0))
	idb := make([]byte, 28)
	order.PutUint16(idb, link)
	order.PutUint32(idb[4:], 65535)
	order.PutUint16(idb[8:], 9)
	order.PutUint16(idb[10:], 1)
	idb[12] = 9
	order.PutUint16(idb[16:], 14)
	order.PutUint16(idb[18:], 8)
	order.PutUint64(idb[20:], 5)
	epb := make([]byte, 20, 20+len(frame))
	order.PutUint32(epb[8:], 1_000_000_001)
	order.PutUint32(epb[12:], uint32(len(frame)))
	order.PutUint32(epb[16:], uint32(len(frame)))
	epb = append(epb, frame...)
	data := ngBlock(order, ngSection, shb)
	data = append(data, ngBlock(order, 1, idb)...)
	return append(data, ngBlock(order, 6, epb)...)
}

func TestPCAPNGMultipleSectionsAndUntimedPacket(t *testing.T) {
	frame := capture(binary.LittleEndian, 0xa1b2c3d4)[40:]
	data := ngFixture(binary.BigEndian, 1, frame)
	data = append(data, ngFixture(binary.LittleEndian, 101, frame[14:])...)
	var length [4]byte
	binary.LittleEndian.PutUint32(length[:], uint32(len(frame)-14))
	simple := append(length[:], frame[14:]...)
	data = append(data, ngBlock(binary.LittleEndian, 3, simple)...)
	got, err := Read(context.Background(), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != "pcapng" || got.Packets != 3 || got.UntimedPackets != 1 || got.Protocols["ipv4_tcp"] != 3 ||
		len(got.LinkTypes) != 2 || got.LinkTypes[0] != 1 || got.LinkTypes[1] != 101 ||
		got.EarliestPacket == nil || got.EarliestPacket.Unix() != 6 || got.EarliestPacket.Nanosecond() != 1 {
		t.Fatalf("unexpected PCAPNG summary: %+v", got)
	}
}

func TestPCAPNGRejectsTruncatedOrInvalidBlocks(t *testing.T) {
	frame := capture(binary.LittleEndian, 0xa1b2c3d4)[40:]
	data := ngFixture(binary.LittleEndian, 1, frame)
	badFooter := bytes.Clone(data)
	badFooter[len(badFooter)-1] ^= 1
	var unknownInterface [20]byte
	binary.LittleEndian.PutUint32(unknownInterface[:], 1)
	for _, input := range [][]byte{
		data[:len(data)-4], append(bytes.Clone(data), 0), badFooter,
		append(bytes.Clone(data), ngBlock(binary.LittleEndian, 6, unknownInterface[:])...),
	} {
		got, err := Read(context.Background(), bytes.NewReader(input))
		if err == nil || got.Packets != 0 {
			t.Fatalf("invalid block produced a summary: %+v, %v", got, err)
		}
	}
}
