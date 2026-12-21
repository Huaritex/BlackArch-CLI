// Package recipes contains reproducible lessons with synthetic local inputs.
package recipes

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"

	"github.com/huaritex/blackarch-cli/internal/pcapsummary"
)

type Expected struct {
	Packets          uint64            `json:"packets"`
	CapturedBytes    uint64            `json:"captured_bytes"`
	OriginalBytes    uint64            `json:"original_bytes"`
	TruncatedPackets uint64            `json:"truncated_packets"`
	Protocols        map[string]uint64 `json:"protocols"`
}

type Recipe struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Objective      string   `json:"objective"`
	Steps          []string `json:"steps"`
	Expected       Expected `json:"expected"`
	Interpretation string   `json:"interpretation"`
	sample         []byte
}

func List() []Recipe {
	return []Recipe{
		{
			ID: "pcap-protocols", Title: "Distinguir TCP y UDP en una captura",
			Objective: "Leer los conteos de protocolos de una captura sintética.",
			Steps:     steps("pcap-protocols"),
			Expected: Expected{Packets: 2, CapturedBytes: 96, OriginalBytes: 96,
				Protocols: map[string]uint64{"ipv4_tcp": 1, "ipv4_udp": 1}},
			Interpretation: "Cada valor cuenta registros de captura clasificados por su cabecera. Dos paquetes no demuestran que haya dos conexiones ni que algún servicio esté expuesto.",
			sample:         capture(packet{protocol: 6, transportBytes: 20}, packet{protocol: 17, transportBytes: 8}),
		},
		{
			ID: "pcap-snaplen", Title: "Reconocer paquetes truncados al capturar",
			Objective: "Distinguir el tamaño almacenado del tamaño original declarado.",
			Steps:     steps("pcap-snaplen"),
			Expected: Expected{Packets: 1, CapturedBytes: 42, OriginalBytes: 82, TruncatedPackets: 1,
				Protocols: map[string]uint64{"ipv4_udp": 1}},
			Interpretation: "El registro conserva 42 bytes de los 82 declarados. La cabecera alcanza para clasificarlo como UDP. El contenido omitido no se puede recuperar del archivo.",
			sample:         capture(packet{protocol: 17, transportBytes: 8, omitted: 40}),
		},
	}
}

func steps(id string) []string {
	file := id + ".pcap"
	return []string{
		"blackarch-cli recipes sample " + id + " " + file,
		"blackarch-cli workflow pcap-summary " + file + " --dry-run",
		"blackarch-cli workflow pcap-summary " + file + " --json",
	}
}

func Get(id string) (Recipe, error) {
	for _, recipe := range List() {
		if recipe.ID == id {
			return recipe, nil
		}
	}
	return Recipe{}, fmt.Errorf("receta desconocida: %q", id)
}

func (r Recipe) Sample() []byte { return bytes.Clone(r.sample) }

func (r Recipe) Verify(ctx context.Context) (pcapsummary.Summary, error) {
	s, err := pcapsummary.Read(ctx, bytes.NewReader(r.sample))
	if err != nil {
		return pcapsummary.Summary{}, err
	}
	e := r.Expected
	if s.Packets != e.Packets || s.CapturedBytes != e.CapturedBytes ||
		s.OriginalBytes != e.OriginalBytes || s.TruncatedPackets != e.TruncatedPackets ||
		!maps.Equal(s.Protocols, e.Protocols) {
		return pcapsummary.Summary{}, fmt.Errorf("la salida de %q difiere del resultado documentado", r.ID)
	}
	return s, nil
}

type packet struct {
	protocol       byte
	transportBytes int
	omitted        uint32
}

func capture(packets ...packet) []byte {
	var header [24]byte
	order := binary.LittleEndian
	order.PutUint32(header[:], 0xa1b2c3d4)
	order.PutUint16(header[4:], 2)
	order.PutUint16(header[6:], 4)
	order.PutUint32(header[16:], 65535)
	order.PutUint32(header[20:], 1)
	data := append([]byte(nil), header[:]...)
	for i, p := range packets {
		frame := make([]byte, 14+20+p.transportBytes)
		frame[12], frame[13] = 8, 0
		ip := frame[14:]
		ip[0], ip[8], ip[9] = 0x45, 64, p.protocol
		binary.BigEndian.PutUint16(ip[2:], uint16(20+p.transportBytes)+uint16(p.omitted))
		copy(ip[12:16], []byte{192, 0, 2, 1})
		copy(ip[16:20], []byte{192, 0, 2, 2})
		transport := ip[20:]
		if p.protocol == 6 {
			transport[12] = 0x50
		} else {
			binary.BigEndian.PutUint16(transport[4:], uint16(p.transportBytes)+uint16(p.omitted))
		}
		var record [16]byte
		order.PutUint32(record[:], 1_700_000_000+uint32(i))
		order.PutUint32(record[8:], uint32(len(frame)))
		order.PutUint32(record[12:], uint32(len(frame))+p.omitted)
		data = append(data, record[:]...)
		data = append(data, frame...)
	}
	return data
}
