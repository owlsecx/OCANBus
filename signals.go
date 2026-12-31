package main

import (
	"fmt"
	"math"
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
	switch {
	case s.Float == 32 && s.Len == 32:
		return float64(math.Float32frombits(uint32(raw)))*s.Scale + s.Offset
	case s.Float == 64 && s.Len == 64:
		return math.Float64frombits(raw)*s.Scale + s.Offset
	case s.Signed:
		return float64(signedRaw(raw, s))*s.Scale + s.Offset
	}
	return float64(raw)*s.Scale + s.Offset
}

// signedRaw is the whole number in the frame, negative when the sign bit is set.
func signedRaw(raw uint64, s dbcSignal) int64 {
	if s.Signed && s.Len > 0 && s.Len < 64 && raw&(1<<uint(s.Len-1)) != 0 {
		return int64(raw) - (1 << uint(s.Len))
	}
	return int64(raw)
}

// fits tells whether every bit of the signal is inside the received bytes.
func (s dbcSignal) fits(n int) bool {
	last := s.Start + s.Len - 1
	if s.Motorola {
		last = (s.Start/8)*8 + (7 - s.Start%8) + s.Len - 1
	}
	return s.Len > 0 && s.Len <= 64 && last < n*8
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
	selector := -1
	for _, s := range m.Signals {
		if s.Mux && s.fits(len(data)) {
			selector = int(rawSignal(data, s))
		}
	}
	for _, s := range m.Signals {
		if s.MuxID >= 0 && s.MuxID != selector || !s.fits(len(data)) {
			continue // this frame does not carry the signal
		}
		raw := rawSignal(data, s)
		d := decoded{Name: s.Name, Raw: raw, Value: physValue(raw, s), Unit: s.Unit}
		if lbl, ok := s.Values[signedRaw(raw, s)]; ok {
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
