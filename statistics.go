package main

import (
	"fmt"
	"sort"
)

type idStat struct {
	ID       uint32
	Ext      bool
	Count    int
	Bytes    int
	FirstT   float64
	LastT    float64
	Periods  []float64
	DLCs     map[int]int
	lastData []byte
	lastOn   map[string]float64 // last time per interface
	hist     [256]int
	changing bool
}

func (s *idStat) idStr() string {
	if s.Ext {
		return fmt.Sprintf("%08X", s.ID)
	}
	return fmt.Sprintf("%03X", s.ID)
}

func (s *idStat) meanPeriod() float64 {
	if len(s.Periods) == 0 {
		return 0
	}
	sum := 0.0
	for _, p := range s.Periods {
		sum += p
	}
	return sum / float64(len(s.Periods))
}

type stats struct {
	Frames   int
	IDs      map[uint32]*idStat
	Order    []uint32
	Span     float64
	ExtCount int
	RTRCount int
	FDCount  int
	Buses    map[string]int
}

func analyzeFrames(frames []frame) *stats {
	st := &stats{IDs: map[uint32]*idStat{}, Buses: map[string]int{}}
	st.Frames = len(frames)
	if len(frames) == 0 {
		return st
	}
	hasTime := frames[0].T != 0 || frames[len(frames)-1].T != 0
	t0, tN := frames[0].T, frames[0].T
	for _, f := range frames {
		if f.T < t0 {
			t0 = f.T
		}
		if f.T > tN {
			tN = f.T
		}
		if f.Ext {
			st.ExtCount++
		}
		if f.RTR {
			st.RTRCount++
		}
		if f.FD {
			st.FDCount++
		}
		s := st.IDs[f.ID]
		if s == nil {
			s = &idStat{ID: f.ID, Ext: f.Ext, FirstT: f.T, DLCs: map[int]int{}, lastOn: map[string]float64{}}
			st.IDs[f.ID] = s
			st.Order = append(st.Order, f.ID)
		}
		if before, ok := s.lastOn[f.Iface]; ok && hasTime && f.T >= before {
			s.Periods = append(s.Periods, f.T-before)
		}
		s.lastOn[f.Iface] = f.T
		st.Buses[f.Iface]++
		for _, c := range f.Data {
			s.hist[c]++
		}
		if s.lastData != nil && !bytesEqual(s.lastData, f.Data) {
			s.changing = true
		}
		s.lastData = f.Data
		s.Count++
		s.Bytes += len(f.Data)
		s.LastT = f.T
		s.DLCs[f.DLC]++
	}
	if hasTime {
		st.Span = tN - t0
	}
	sort.SliceStable(st.Order, func(i, j int) bool { return st.IDs[st.Order[i]].Count > st.IDs[st.Order[j]].Count })
	return st
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// busLoad estimates utilisation: ~ (frames × avg bits/frame) / bitrate / span.
func busLoad(st *stats) float64 {
	if st.Span <= 0 || CFG.Bitrate <= 0 {
		return 0
	}
	bits := 0.0
	for _, s := range st.IDs {
		perFrame := 47.0 // 11-bit standard frame overhead
		if s.Ext {
			perFrame = 67.0
		}
		avgData := float64(s.Bytes) / float64(s.Count) * 8
		bits += float64(s.Count) * (perFrame + avgData)
	}
	return bits / float64(CFG.Bitrate) / st.Span * 100 / float64(max(1, len(st.Buses)))
}

func idName(id uint32, d *dbc) string {
	if d != nil {
		if m := d.Messages[id]; m != nil {
			return m.Name
		}
	}
	base := id & 0x780
	if id <= 0x7FF {
		if s, ok := canopenIDs[base]; ok {
			if node := id & 0x7F; node > 0 {
				return fmt.Sprintf("%s(node %d)", s, node)
			}
			return s
		}
	}
	return ""
}

var canopenIDs = map[uint32]string{
	0x000: "NMT", 0x080: "SYNC/EMCY", 0x100: "TIME",
	0x180: "TPDO1", 0x200: "RPDO1", 0x280: "TPDO2", 0x300: "RPDO2",
	0x380: "TPDO3", 0x400: "RPDO3", 0x480: "TPDO4", 0x500: "RPDO4",
	0x580: "TSDO", 0x600: "RSDO", 0x700: "Heartbeat",
}
