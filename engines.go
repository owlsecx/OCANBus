package main

import (
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

func statsReport(frames []frame, st *stats, d *dbc, src string) *Report {
	r := newReport("CAN Statistics", src)
	r.AddHL("Frames", groupDigits(int64(st.Frames)))
	r.Add("Unique IDs", strconv.Itoa(len(st.IDs)))
	if st.Span > 0 {
		r.Add("Duration", fmt.Sprintf("%.3f s", st.Span))
		r.Add("Frame rate", fmt.Sprintf("%.0f frames/s", float64(st.Frames)/st.Span))
		r.AddRaw("Est. bus load", fmt.Sprintf("%.1f%%  @ %s bit/s", busLoad(st), groupDigits(int64(CFG.Bitrate))), busLoad(st), "%", true)
	}
	kinds := []string{}
	if st.ExtCount > 0 {
		kinds = append(kinds, fmt.Sprintf("%d extended", st.ExtCount))
	}
	if st.RTRCount > 0 {
		kinds = append(kinds, fmt.Sprintf("%d RTR", st.RTRCount))
	}
	if st.FDCount > 0 {
		kinds = append(kinds, fmt.Sprintf("%d CAN-FD", st.FDCount))
	}
	if len(kinds) > 0 {
		r.Add("Frame types", strings.Join(kinds, ", "))
	}
	var rows [][]string
	for i, id := range st.Order {
		if i >= CFG.Rows {
			break
		}
		s := st.IDs[id]
		period := "-"
		if p := s.meanPeriod(); p > 0 {
			period = fmt.Sprintf("%.1f ms", p*1000)
		}
		name := idName(id, d)
		rows = append(rows, []string{s.idStr(), name, groupDigits(int64(s.Count)),
			fmt.Sprintf("%.1f%%", float64(s.Count)/float64(st.Frames)*100), period, dlcStr(s), payloadSample(frames, id)})
	}
	r.SetTable([]string{"ID", "Name", "Count", "Share", "Period", "DLC", "Last payload"}, rows)
	if len(st.Order) > CFG.Rows {
		r.Note(fmt.Sprintf("%d more IDs — raise 'Rows in tables' or save the report.", len(st.Order)-CFG.Rows))
	}
	return r
}

func dlcStr(s *idStat) string {
	if len(s.DLCs) == 1 {
		for k := range s.DLCs {
			return strconv.Itoa(k)
		}
	}
	var ks []int
	for k := range s.DLCs {
		ks = append(ks, k)
	}
	sort.Ints(ks)
	parts := make([]string, len(ks))
	for i, k := range ks {
		parts[i] = strconv.Itoa(k)
	}
	return strings.Join(parts, "/")
}

func payloadSample(frames []frame, id uint32) string {
	for i := len(frames) - 1; i >= 0; i-- {
		if frames[i].ID == id {
			return hex.EncodeToString(frames[i].Data)
		}
	}
	return ""
}

func decodeReport(frames []frame, d *dbc, src string, filter uint32, hasFilter bool) *Report {
	r := newReport("CAN Decode", src)
	matched, shown := 0, 0
	var rows [][]string
	for _, f := range frames {
		if hasFilter && f.ID != filter {
			continue
		}
		matched++
		m := d.Messages[f.ID]
		if m == nil {
			if shown < CFG.Rows {
				rows = append(rows, []string{fmtT(f.T), f.idStr(), "(not in DBC)", hex.EncodeToString(f.Data), ""})
				shown++
			}
			continue
		}
		decs := decodeMessage(f.Data, m)
		parts := make([]string, 0, len(decs))
		for _, dec := range decs {
			v := fmtSignalValue(dec)
			if dec.OOR {
				v = color(v+"!", cRed+cBold)
			}
			parts = append(parts, dec.Name+"="+v)
		}
		if shown < CFG.Rows {
			rows = append(rows, []string{fmtT(f.T), f.idStr(), m.Name, hex.EncodeToString(f.Data), trunc(strings.Join(parts, " "), 70)})
			shown++
		}
	}
	r.AddHL("Frames decoded", groupDigits(int64(matched)))
	r.Add("DBC messages", strconv.Itoa(len(d.Messages)))
	r.SetTable([]string{"Time", "ID", "Message", "Raw", "Signals"}, rows)
	if matched > shown {
		r.Note(fmt.Sprintf("Showing %d of %d frames.", shown, matched))
	}
	return r
}

func fmtT(t float64) string {
	if t == 0 {
		return "-"
	}
	if t > 1e8 { // absolute epoch
		return time.Unix(int64(t), int64((t-math.Floor(t))*1e9)).Format("15:04:05.000")
	}
	return fmt.Sprintf("%.3f", t)
}

func udsReport(frames []frame, src string) *Report {
	r := newReport("UDS / OBD-II Decode", src)
	var rows [][]string
	count := 0
	for _, f := range frames {
		if !isDiagID(f.ID) {
			continue
		}
		msg, ok := decodeUDS(f.ID, f.Data)
		if !ok {
			continue
		}
		count++
		if len(rows) < CFG.Rows {
			rows = append(rows, []string{fmtT(f.T), f.idStr(), hex.EncodeToString(f.Data), msg})
		}
	}
	r.AddHL("Diagnostic frames", groupDigits(int64(count)))
	if count == 0 {
		r.Note("No UDS/OBD-II frames found (diagnostic IDs 0x7DF, 0x7E0-0x7EF or 29-bit 0x18DAxxxx).")
	}
	r.SetTable([]string{"Time", "ID", "Payload", "Decoded"}, rows)
	return r
}

func timelineReport(frames []frame, st *stats, src string) *Report {
	r := newReport("Bus Timeline", src)
	top := st.Order
	if len(top) > 20 {
		top = top[:20]
	}
	r.Add("Top IDs", strconv.Itoa(len(top)))
	width := 60
	span := st.Span
	if span <= 0 {
		span = float64(len(frames))
	}
	var body strings.Builder
	for _, id := range top {
		line := make([]byte, width)
		for i := range line {
			line[i] = ' '
		}
		for _, f := range frames {
			if f.ID != id {
				continue
			}
			pos := 0
			if st.Span > 0 {
				pos = int((f.T - frames[0].T) / span * float64(width-1))
			}
			if pos >= 0 && pos < width {
				line[pos] = '|'
			}
		}
		fmt.Fprintf(&body, "%-8s %s\n", st.IDs[id].idStr(), string(line))
	}
	r.Body = body.String()
	r.Note("Each row is one arbitration ID; columns are time left→right. Dense rows are periodic traffic.")
	return r
}

func idMapReport(st *stats, d *dbc, src string) *Report {
	r := newReport("ID Map", src)
	var rows [][]string
	ids := append([]uint32(nil), st.Order...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for i, id := range ids {
		if i >= CFG.Rows {
			break
		}
		s := st.IDs[id]
		kind := "standard"
		if s.Ext {
			kind = "extended"
		}
		role := idName(id, d)
		if isDiagID(id) {
			role = firstNonEmpty(role, "diagnostic")
		}
		rows = append(rows, []string{s.idStr(), kind, role, groupDigits(int64(s.Count))})
	}
	r.AddHL("Unique IDs", strconv.Itoa(len(st.IDs)))
	r.SetTable([]string{"ID", "Type", "Role", "Count"}, rows)
	return r
}
