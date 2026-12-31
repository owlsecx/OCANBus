package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

func detectAnomalies(frames []frame, st *stats, d *dbc, r *Report) {
	if st.Frames == 0 {
		return
	}
	// 1. flooding — one ID dominates the bus
	top := st.Order[0]
	share := float64(st.IDs[top].Count) / float64(st.Frames) * 100
	title := fmt.Sprintf("ID %03X is %.0f%% of all traffic", top, share)
	if st.Span > 0 { // with time stamps: the part of the bus one ID takes within 100 ms
		top, share = busiestID(frames)
		title = fmt.Sprintf("ID %03X takes %.0f%% of the bus", top, share)
	}
	if share >= float64(CFG.FloodPct) && st.Frames > 20 {
		r.AddFinding(Finding{ID: "CAN-FLOOD", Severity: SevHigh, Title: title,
			Subject: fmt.Sprintf("0x%X", top), ATTCK: []string{"T0814"}, CWE: "CWE-400",
			Description: "A single arbitration ID dominates the bus — consistent with a flooding / bus-off attack or a stuck ECU.",
			Remediation: "Confirm the source ECU; a gateway or IDS should rate-limit this ID.", Reference: "MITRE ATT&CK ICS T0814 (Denial of Service)"})
	}
	// 2. high-priority flood (low ID wins arbitration, can starve the bus)
	if st.IDs[0x000] != nil && st.IDs[0x000].Count > 10 {
		r.AddFinding(Finding{ID: "CAN-PRIO", Severity: SevMedium, Title: "Repeated ID 0x000 frames (highest priority)",
			Subject: "0x000", ATTCK: []string{"T0814"}, Description: "ID 0 always wins arbitration; flooding it can starve every other ECU."})
	}
	// 3. bus load
	if load := busLoad(st); load > 80 {
		r.AddFinding(Finding{ID: "CAN-LOAD", Severity: SevMedium, Title: fmt.Sprintf("Estimated bus load %.0f%%", load),
			Subject: "bus", Description: fmt.Sprintf("At %s bit/s the capture implies very high utilisation; frames may be delayed.", groupDigits(int64(CFG.Bitrate)))})
	}
	// 4. cadence breaks and counter stalls on periodic IDs
	for _, id := range st.Order {
		s := st.IDs[id]
		if len(s.Periods) < 8 {
			continue
		}
		mean := s.meanPeriod()
		if mean <= 0 {
			continue
		}
		var jitter, gaps float64
		breaks := 0
		for _, p := range s.Periods {
			jitter += math.Abs(p - mean)
			if p > mean*3 {
				breaks++
			}
			gaps = math.Max(gaps, p)
		}
		jitter /= float64(len(s.Periods))
		if mean < 1 && jitter/mean < 0.25 && breaks > 0 && gaps > mean*5 {
			r.AddFinding(Finding{ID: "CAN-GAP", Severity: SevMedium, Title: fmt.Sprintf("Periodic ID %s dropped out (%d gap[s])", s.idStr(), breaks),
				Subject: fmt.Sprintf("0x%X", id), ATTCK: []string{"T0814"},
				Description: fmt.Sprintf("Normally every %.1f ms; a gap of %.0f ms suggests the real ECU was silenced (bus-off / spoofing takeover).", mean*1000, gaps*1000)})
		}
	}
	// 5. duplicate / spoofed IDs: a periodic ID that suddenly doubles its rate
	for _, id := range st.Order {
		s := st.IDs[id]
		if len(s.Periods) < 20 {
			continue
		}
		short, mean := 0, s.meanPeriod()
		for _, p := range s.Periods {
			if mean > 0 && p < mean*0.4 {
				short++
			}
		}
		if mean > 0 && mean < 0.5 && (float64(short)/float64(len(s.Periods)) > 0.15 || splitGaps(s.Periods) >= 5) {
			r.AddFinding(Finding{ID: "CAN-INJECT", Severity: SevHigh, Title: fmt.Sprintf("ID %s shows injected frames (doubled cadence)", s.idStr()),
				Subject: fmt.Sprintf("0x%X", id), ATTCK: []string{"T0856"}, CWE: "CWE-345",
				Description: "Extra frames arrive between the genuine periodic ones — the classic signature of message injection / spoofing on CAN.",
				Remediation: "Correlate with the real ECU's counter/CRC; deploy message authentication (e.g. AUTOSAR SecOC)."})
		}
	}
	// 6. diagnostic activity on the wire
	diagSeen, secAccess := map[string]bool{}, false
	for _, f := range frames {
		if isDiagID(f.ID) {
			if msg, ok := decodeUDS(f.ID, f.Data); ok {
				diagSeen[msg] = true
				if strings.Contains(msg, "SecurityAccess") {
					secAccess = true
				}
			}
		}
	}
	if secAccess {
		r.AddFinding(Finding{ID: "CAN-SECACCESS", Severity: SevHigh, Title: "UDS SecurityAccess (0x27) seen on the bus",
			Subject: "diagnostics", ATTCK: []string{"T0859"}, CWE: "CWE-1390",
			Description: "A tester requested a seed / sent a key to unlock a protected ECU. Expected during programming; suspicious otherwise.",
			Remediation: "Confirm an authorised tester session; CAN SecurityAccess seeds are often brute-forceable."})
	}
	seen := make([]string, 0, len(diagSeen))
	for msg := range diagSeen {
		seen = append(seen, msg)
	}
	sort.Strings(seen)
	for _, msg := range seen {
		if strings.Contains(msg, "programming") || strings.Contains(msg, "RequestDownload") || strings.Contains(msg, "ECUReset") {
			r.AddFinding(Finding{ID: "CAN-DIAG", Severity: SevMedium, Title: "Diagnostic activity: " + msg,
				Subject: "diagnostics", ATTCK: []string{"T0858"}, Description: "Potentially state-changing UDS service observed."})
		}
	}
	// 7. payload entropy — encrypted/random data is unusual on plain CAN signals
	for _, id := range st.Order {
		s := st.IDs[id]
		if s.Bytes < 2048 || !s.changing { // a few bytes say nothing about randomness
			continue
		}
		e := 0.0
		for _, n := range s.hist {
			if n > 0 {
				p := float64(n) / float64(s.Bytes)
				e -= p * math.Log2(p)
			}
		}
		if e > 7.6 {
			r.AddFinding(Finding{ID: "CAN-ENTROPY", Severity: SevLow, Title: fmt.Sprintf("High-entropy payload on ID %s", s.idStr()),
				Subject: fmt.Sprintf("0x%X", id), Description: fmt.Sprintf("Entropy %.2f bits/byte over all payloads — unusual for physical signals; could be encrypted, compressed or fuzzing traffic.", e)})
		}
	}
	// 8. inconsistent DLC for one ID
	for _, id := range st.Order {
		s := st.IDs[id]
		if len(s.DLCs) > 1 && s.Count > 10 {
			var dl []string
			for k := range s.DLCs {
				dl = append(dl, strconv.Itoa(k))
			}
			sort.Strings(dl)
			r.AddFinding(Finding{ID: "CAN-DLC", Severity: SevLow, Title: fmt.Sprintf("ID %s uses varying DLCs (%s)", s.idStr(), strings.Join(dl, ",")),
				Subject: fmt.Sprintf("0x%X", id), Description: "A genuine message usually keeps a fixed length; varying DLC can mean spoofing or a malformed sender."})
		}
	}
	// 9. DBC range violations
	if d != nil {
		oorSeen := map[string]bool{}
		for _, f := range frames {
			if m := d.Messages[f.ID]; m != nil {
				for _, dec := range decodeMessage(f.Data, m) {
					key := m.Name + "." + dec.Name
					if dec.OOR && !oorSeen[key] {
						oorSeen[key] = true
						r.AddFinding(Finding{ID: "CAN-RANGE", Severity: SevMedium, Title: fmt.Sprintf("%s.%s out of range (%s)", m.Name, dec.Name, fmtSignalValue(dec)),
							Subject: fmt.Sprintf("0x%X", f.ID), Description: "Decoded engineering value exceeds the DBC min/max — sensor fault or crafted frame."})
					}
				}
			}
		}
	}
	if len(r.Findings) == 0 {
		title := "No anomalies detected in this capture"
		if st.Span <= 0 {
			title = "No anomalies found, but without time stamps only a part could be checked"
		}
		r.AddFinding(Finding{Severity: SevInfo, Title: title, Subject: "bus"})
	}
	captureNotes(r, st)
}

// busiestID finds the ID that takes the largest part of the bus within any
// 100 ms, in percent of what the bitrate allows.
func busiestID(frames []frame) (uint32, float64) {
	const window = 0.1
	type slot struct {
		id    uint32
		iface string
		n     int64
	}
	bits := map[slot]float64{}
	for _, f := range frames {
		size := 47.0 + float64(len(f.Data))*8
		if f.Ext {
			size += 20
		}
		bits[slot{f.ID, f.Iface, int64(f.T / window)}] += size
	}
	var id uint32
	most := 0.0
	for k, b := range bits {
		if b > most || b == most && k.id < id {
			id, most = k.id, b
		}
	}
	return id, math.Min(100, most/(float64(CFG.Bitrate)*window)*100)
}

// splitGaps counts the normal gaps of a periodic ID that an extra frame cuts
// in two: the short gap and its neighbour together make one period.
func splitGaps(periods []float64) int {
	sorted := append([]float64(nil), periods...)
	sort.Float64s(sorted)
	mid := sorted[len(sorted)/2]
	near := func(p float64) bool { return math.Abs(p-mid) <= mid/4 }
	regular, split := 0, 0
	for i, p := range periods {
		if near(p) {
			regular++
		}
		if p < mid*0.6 && i+1 < len(periods) && near(p+periods[i+1]) {
			split++
		}
	}
	if mid <= 0 || float64(regular) < 0.6*float64(len(periods)) {
		return 0
	}
	return split
}
