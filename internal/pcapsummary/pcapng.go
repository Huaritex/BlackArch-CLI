package pcapsummary

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"slices"
	"time"
)

const ngSection = 0x0a0d0d0a

type ngInterface struct {
	link           uint16
	snap           uint32
	ticksPerSecond uint64
	offsetSeconds  int64
}

type ngReader struct {
	r          io.Reader
	ctx        context.Context
	order      binary.ByteOrder
	interfaces []ngInterface
	links      map[uint16]struct{}
	summary    Summary
}

func readNG(ctx context.Context, r io.Reader) (Summary, error) {
	n := ngReader{r: r, ctx: ctx, links: make(map[uint16]struct{}),
		summary: newSummary(Header{Format: "pcapng", TimestampResolution: "per_interface"})}
	if err := n.block(true); err != nil {
		return Summary{}, err
	}
	for {
		err := n.block(false)
		if err == io.EOF {
			break
		}
		if err != nil {
			return Summary{}, err
		}
	}
	s := n.summary
	s.Coverage.LinkTypeSupported = len(n.links) > 0
	for link := range n.links {
		s.LinkTypes = append(s.LinkTypes, link)
		s.Coverage.LinkTypeSupported = s.Coverage.LinkTypeSupported && (Header{LinkType: link}).SupportsClassification()
	}
	slices.Sort(s.LinkTypes)
	if len(s.LinkTypes) == 1 {
		s.LinkType = s.LinkTypes[0]
	}
	return s, nil
}

func (n *ngReader) block(first bool) error {
	if err := n.ctx.Err(); err != nil {
		return err
	}
	var head [8]byte
	if _, err := io.ReadFull(n.r, head[:]); err != nil {
		if !first && errors.Is(err, io.EOF) {
			return io.EOF
		}
		return fmt.Errorf("cabecera de bloque PCAPNG incompleta: %w", err)
	}
	section := binary.BigEndian.Uint32(head[:]) == ngSection
	minimum, consumed := uint32(12), int64(0)
	if section {
		minimum, consumed = 28, 4
		var magic [4]byte
		if _, err := io.ReadFull(n.r, magic[:]); err != nil {
			return fmt.Errorf("orden de bytes PCAPNG incompleto: %w", err)
		}
		switch binary.BigEndian.Uint32(magic[:]) {
		case 0x1a2b3c4d:
			n.order = binary.BigEndian
		case 0x4d3c2b1a:
			n.order = binary.LittleEndian
		default:
			return errors.New("orden de bytes PCAPNG inválido")
		}
	} else if first || n.order == nil {
		return errors.New("PCAPNG requiere una cabecera de sección")
	}
	kind, length := n.order.Uint32(head[:]), n.order.Uint32(head[4:])
	if length < minimum || length%4 != 0 {
		return fmt.Errorf("longitud inválida del bloque PCAPNG %d", kind)
	}
	body := &io.LimitedReader{R: n.r, N: int64(length) - 12 - consumed}
	var err error
	switch kind {
	case ngSection:
		var fixed [12]byte
		_, err = io.ReadFull(body, fixed[:])
		if err == nil {
			if n.order.Uint16(fixed[:]) != 1 {
				return errors.New("solo se admite PCAPNG con versión mayor 1")
			}
			n.interfaces = n.interfaces[:0]
		}
	case 1:
		err = n.addInterface(body)
	case 2, 3, 6:
		err = n.readPacket(kind, body)
	}
	if err == nil {
		err = discardContext(n.ctx, body, body.N)
	}
	if err != nil {
		return fmt.Errorf("bloque PCAPNG %d: %w", kind, err)
	}
	var trailer [4]byte
	if _, err := io.ReadFull(n.r, trailer[:]); err != nil {
		return fmt.Errorf("cierre de bloque PCAPNG incompleto: %w", err)
	}
	if n.order.Uint32(trailer[:]) != length {
		return errors.New("las longitudes inicial y final del bloque PCAPNG difieren")
	}
	return nil
}

func (n *ngReader) addInterface(body *io.LimitedReader) error {
	if len(n.interfaces) >= 4096 {
		return errors.New("límite de interfaces por sección PCAPNG excedido")
	}
	var fixed [8]byte
	if _, err := io.ReadFull(body, fixed[:]); err != nil {
		return err
	}
	intf := ngInterface{link: n.order.Uint16(fixed[:]), snap: n.order.Uint32(fixed[4:]), ticksPerSecond: 1_000_000}
	var option [4]byte
	for body.N > 0 {
		if err := n.ctx.Err(); err != nil {
			return err
		}
		if _, err := io.ReadFull(body, option[:]); err != nil {
			return err
		}
		code, size := n.order.Uint16(option[:]), n.order.Uint16(option[2:])
		if code == 0 {
			if size != 0 || body.N != 0 {
				return errors.New("fin de opciones de interfaz PCAPNG inválido")
			}
			break
		}
		switch code {
		case 9:
			if size != 1 {
				return errors.New("resolución temporal PCAPNG inválida")
			}
			var v [1]byte
			if _, err := io.ReadFull(body, v[:]); err != nil {
				return err
			}
			if v[0]&0x80 != 0 {
				intf.ticksPerSecond = uint64(1) << (v[0] & 0x7f)
			} else {
				intf.ticksPerSecond = 1
				for range v[0] {
					if intf.ticksPerSecond > math.MaxUint64/10 {
						return errors.New("resolución temporal decimal PCAPNG excedida")
					}
					intf.ticksPerSecond *= 10
				}
			}
			if intf.ticksPerSecond == 0 {
				return errors.New("resolución temporal binaria PCAPNG excedida")
			}
			if err := discardContext(n.ctx, body, 3); err != nil {
				return err
			}
		case 14:
			if size != 8 {
				return errors.New("desplazamiento temporal PCAPNG inválido")
			}
			var v [8]byte
			if _, err := io.ReadFull(body, v[:]); err != nil {
				return err
			}
			intf.offsetSeconds = int64(n.order.Uint64(v[:]))
		default:
			if err := discardContext(n.ctx, body, aligned4(uint32(size))); err != nil {
				return err
			}
		}
	}
	n.interfaces = append(n.interfaces, intf)
	n.links[intf.link] = struct{}{}
	return nil
}

func (n *ngReader) readPacket(kind uint32, body *io.LimitedReader) error {
	var fixed [20]byte
	var index, captured, original uint32
	if kind == 3 {
		if _, err := io.ReadFull(body, fixed[:4]); err != nil {
			return err
		}
		original = n.order.Uint32(fixed[:4])
	} else {
		if _, err := io.ReadFull(body, fixed[:]); err != nil {
			return err
		}
		index = n.order.Uint32(fixed[:4])
		if kind == 2 {
			index = uint32(n.order.Uint16(fixed[:2]))
		}
		captured, original = n.order.Uint32(fixed[12:]), n.order.Uint32(fixed[16:])
	}
	if uint64(index) >= uint64(len(n.interfaces)) {
		return errors.New("paquete hace referencia a una interfaz inexistente")
	}
	intf := n.interfaces[index]
	var timestamp *time.Time
	if kind == 3 {
		captured = original
		if intf.snap != 0 {
			captured = min(captured, intf.snap)
		}
		if aligned4(captured) != body.N {
			return errors.New("longitud inválida de un bloque de paquete simple")
		}
	} else {
		ticks := uint64(n.order.Uint32(fixed[4:]))<<32 | uint64(n.order.Uint32(fixed[8:]))
		ts, err := packetTime(intf, ticks)
		if err != nil {
			return err
		}
		timestamp = &ts
	}
	if captured > original || (intf.snap != 0 && captured > intf.snap) || aligned4(captured) > body.N {
		return errors.New("longitudes de paquete PCAPNG inválidas")
	}
	var prefix [512]byte
	count := min(int64(captured), int64(len(prefix)))
	if _, err := io.ReadFull(body, prefix[:count]); err != nil {
		return err
	}
	if err := discardContext(n.ctx, body, aligned4(captured)-count); err != nil {
		return err
	}
	n.summary.add(captured, original, intf.link, prefix[:count], timestamp)
	return nil
}

func aligned4(n uint32) int64 { return (int64(n) + 3) &^ 3 }

func packetTime(intf ngInterface, ticks uint64) (time.Time, error) {
	seconds, fraction := ticks/intf.ticksPerSecond, ticks%intf.ticksPerSecond
	if seconds > math.MaxInt64 || (intf.offsetSeconds > 0 && int64(seconds) > math.MaxInt64-intf.offsetSeconds) {
		return time.Time{}, errors.New("marca de tiempo PCAPNG fuera de rango")
	}
	hi, lo := bits.Mul64(fraction, 1_000_000_000)
	ns, _ := bits.Div64(hi, lo, intf.ticksPerSecond)
	s := int64(seconds) + intf.offsetSeconds
	if s < -62167219200 || s > 253402300799 {
		return time.Time{}, errors.New("marca de tiempo PCAPNG fuera del rango civil admitido")
	}
	return time.Unix(s, int64(ns)).UTC(), nil
}

func discardContext(ctx context.Context, r io.Reader, count int64) error {
	var buffer [8192]byte
	for count > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(count, int64(len(buffer)))
		if _, err := io.ReadFull(r, buffer[:n]); err != nil {
			return err
		}
		count -= n
	}
	return nil
}
