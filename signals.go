package main

import (
	"fmt"
	"strconv"
)

// rawSignal extracts a dbcSignal's raw integer, honouring Intel/Motorola layout.
func rawSignal(data []byte, s dbcSignal) uint64 {
	var raw uint64
	if s.Motorola {
		// big-endian (sawtooth): convert the DBC start bit to a sequential
		// MSB-first index, then read the signal most-significant bit first.
		seq := (s.Start/8)*8 + (7 - s.Start%8)
		for i := 0; i < s.Len; i++ {
			pos := seq + i
			byteIdx := pos / 8
			if byteIdx < len(data) {
				bitInByte := 7 - (pos % 8)
				if data[byteIdx]&(1<<uint(bitInByte)) != 0 {
					raw |= 1 << uint(s.Len-1-i)
				}
			}
		}
	} else {
		for i := 0; i < s.Len; i++ {
			bit := s.Start + i
			byteIdx := bit / 8
			if byteIdx < len(data) {
				if data[byteIdx]&(1<<uint(bit%8)) != 0 {
					raw |= 1 << uint(i)
				}
			}
		}
	}
	return raw
}

func physValue(raw uint64, s dbcSignal) float64 {
	v := float64(raw)
	if s.Signed && s.Len > 0 && s.Len < 64 && raw&(1<<uint(s.Len-1)) != 0 {
		v = float64(int64(raw) - (1 << uint(s.Len)))
	}
	return v*s.Scale + s.Offset
}

type decoded struct {
	Name  string
	Raw   uint64
	Value float64
	Unit  string
	Label string
	OOR   bool
}

func decodeMessage(data []byte, m *message) []decoded {
	var out []decoded
	for _, s := range m.Signals {
		raw := rawSignal(data, s)
		d := decoded{Name: s.Name, Raw: raw, Value: physValue(raw, s), Unit: s.Unit}
		if lbl, ok := s.Values[int64(raw)]; ok {
			d.Label = lbl
		}
		if s.Min != s.Max && (d.Value < s.Min || d.Value > s.Max) {
			d.OOR = true
		}
		out = append(out, d)
	}
	return out
}

func fmtSignalValue(d decoded) string {
	v := strconv.FormatFloat(d.Value, 'f', -1, 64)
	if d.Label != "" {
		return fmt.Sprintf("%s (%s)", d.Label, v)
	}
	if d.Unit != "" {
		return v + " " + d.Unit
	}
	return v
}
