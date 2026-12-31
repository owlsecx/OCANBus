package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var cache struct {
	path   string
	frames []frame
	fmt    string
	dbc    *dbc
	dbcSrc string
}

func loadInto() ([]frame, string, bool) {
	section("Capture")
	if cache.frames != nil {
		hintMsg("Loaded: " + cache.path + fmt.Sprintf("  (%d frames) — Enter to reuse", len(cache.frames)))
		p := cleanPath(ask("Capture path"))
		if p == "" {
			return cache.frames, cache.path, true
		}
		frames, ff, err := loadCapture(p)
		if !handleErr(err) {
			return nil, "", false
		}
		cache.path, cache.frames, cache.fmt = p, frames, ff
		okMsg(fmt.Sprintf("Loaded %d frames (%s)", len(frames), ff))
		return frames, p, true
	}
	p := askFile("Capture path (candump / log / CSV)")
	frames, ff, err := loadCapture(p)
	if !handleErr(err) {
		return nil, "", false
	}
	cache.path, cache.frames, cache.fmt = p, frames, ff
	okMsg(fmt.Sprintf("Loaded %d frames (%s)", len(frames), ff))
	return frames, p, true
}

func askDBCOptional() *dbc {
	if cache.dbc != nil {
		if askYN("Use the loaded DBC ("+filepath.Base(cache.dbcSrc)+")?", true) {
			return cache.dbc
		}
	}
	if !askYN("Load a DBC file to decode signals?", false) {
		return nil
	}
	p := askFile("DBC path")
	f, err := os.Open(p)
	if !handleErr(err) {
		return nil
	}
	defer f.Close()
	d, err := parseDBC(f)
	if !handleErr(err) {
		return nil
	}
	cache.dbc, cache.dbcSrc = d, p
	okMsg(fmt.Sprintf("Loaded %d messages from %s", len(d.Messages), filepath.Base(p)))
	return d
}

func moduleStats(ctx context.Context) {
	printHeader("Statistics — per-ID counts, period, bus load")
	frames, src, ok := loadInto()
	if !ok {
		return
	}
	finishReport(statsReport(frames, analyzeFrames(frames), cache.dbc, src))
}

func moduleDecode(ctx context.Context) {
	printHeader("Decode Signals with a DBC")
	frames, src, ok := loadInto()
	if !ok {
		return
	}
	d := cache.dbc
	if d == nil {
		d = askDBCOptional()
	}
	if d == nil {
		warnMsg("A DBC file is needed to decode signals.")
		return
	}
	var filter uint32
	hasFilter := false
	if ids := ask("Filter to one ID (hex, Enter = all)"); ids != "" {
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(ids), "0x"), 16, 32)
		if err != nil {
			errMsg("Not a hexadecimal ID: " + ids)
			return
		}
		filter, hasFilter = uint32(v), true
	}
	finishReport(decodeReport(frames, d, src, filter, hasFilter))
}

func moduleAnomalies(ctx context.Context) {
	printHeader("Anomaly Detection")
	hintMsg("Flooding, injection, cadence breaks, diagnostics, entropy and DLC checks.")
	frames, src, ok := loadInto()
	if !ok {
		return
	}
	st := analyzeFrames(frames)
	r := newReport("CAN Anomaly Scan", src)
	r.AddHL("Frames", groupDigits(int64(st.Frames)))
	r.Add("Unique IDs", strconv.Itoa(len(st.IDs)))
	detectAnomalies(frames, st, cache.dbc, r)
	finishReport(r)
}

func moduleTiming(ctx context.Context) {
	printHeader("Timing & Bus Timeline")
	frames, src, ok := loadInto()
	if !ok {
		return
	}
	st := analyzeFrames(frames)
	if st.Span <= 0 {
		warnMsg("This capture has no timestamps — timing analysis is unavailable.")
		return
	}
	r := timelineReport(frames, st, src)
	r.Print()
	r.SkipPrint = true
	finishReport(r)
}

func moduleUDS(ctx context.Context) {
	printHeader("UDS / OBD-II Decoder")
	frames, src, ok := loadInto()
	if !ok {
		return
	}
	finishReport(udsReport(frames, src))
}

func moduleIDMap(ctx context.Context) {
	printHeader("ID Map")
	frames, src, ok := loadInto()
	if !ok {
		return
	}
	finishReport(idMapReport(analyzeFrames(frames), cache.dbc, src))
}

func moduleLoadDBC(ctx context.Context) {
	printHeader("Load / Inspect a DBC")
	p := askFile("DBC path")
	f, err := os.Open(p)
	if !handleErr(err) {
		return
	}
	defer f.Close()
	d, err := parseDBC(f)
	if !handleErr(err) {
		return
	}
	cache.dbc, cache.dbcSrc = d, p
	r := newReport("DBC Inspect", p)
	r.AddHL("Messages", strconv.Itoa(len(d.Messages)))
	sigs := 0
	var rows [][]string
	for _, id := range d.Order {
		m := d.Messages[id]
		sigs += len(m.Signals)
		var sn []string
		for _, s := range m.Signals {
			sn = append(sn, s.Name)
		}
		idstr := fmt.Sprintf("%03X", id)
		if m.Ext {
			idstr = fmt.Sprintf("%08X", id)
		}
		rows = append(rows, []string{idstr, m.Name, strconv.Itoa(m.DLC), strconv.Itoa(len(m.Signals)), trunc(strings.Join(sn, ", "), 50)})
	}
	r.Add("Signals", strconv.Itoa(sigs))
	r.SetTable([]string{"ID", "Message", "DLC", "Signals", "Signal names"}, rows)
	okMsg("DBC cached — other modules will use it.")
	finishReport(r)
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate Demo Capture + DBC")
	attack := askYN("Include attack traffic (injection, flood, UDS)?", true)
	cap, note := demoCapture(attack)
	section("Save")
	capPath := saveToLocation(cap, "can_demo.log")
	if capPath == "" {
		return
	}
	infoMsg("Capture is " + note + ".")
	dbcPath := filepath.Join(filepath.Dir(capPath), "can_demo.dbc")
	if err := os.WriteFile(dbcPath, demoDBC(), 0o644); err == nil {
		okMsg("DBC → " + dbcPath)
	}
	logResult("Generate Demo", capPath, note)
	if askYN("Load it and run the anomaly scan now?", true) {
		frames, ff, err := loadCapture(capPath)
		if !handleErr(err) {
			return
		}
		cache.path, cache.frames, cache.fmt = capPath, frames, ff
		if f, err := os.Open(dbcPath); err == nil {
			cache.dbc, _ = parseDBC(f)
			cache.dbcSrc = dbcPath
			f.Close()
		}
		st := analyzeFrames(frames)
		r := newReport("CAN Anomaly Scan", capPath)
		r.AddHL("Frames", groupDigits(int64(st.Frames)))
		detectAnomalies(frames, st, cache.dbc, r)
		finishReport(r)
	}
}

func moduleReference(ctx context.Context) {
	printHeader("CAN / UDS Reference")
	section("Capture formats OCANBus reads")
	table([]string{"Format", "Example"}, [][]string{
		{"candump -l / -L", "(1684912.123456) can0 123#DEADBEEF"},
		{"candump screen", "can0  123   [4]  DE AD BE EF"},
		{"plain log", "1684912.123456 can0 123#DEADBEEF"},
		{"ASCII", "123#DEADBEEF   (or 18DAF110#02100300 for 29-bit)"},
		{"CAN-FD", "123##1DEADBEEF   (## + flags nibble)"},
		{"CSV", "SavvyCAN / generic: time,id,ext,rtr,bus,len,d0..d7"},
	}, []string{cCyan, cWhite})
	section("Diagnostic IDs")
	kv("0x7DF", "OBD-II functional request (broadcast)")
	kv("0x7E0-0x7E7", "UDS/OBD physical requests to ECUs")
	kv("0x7E8-0x7EF", "UDS/OBD responses from ECUs")
	kv("0x18DAxxyy", "29-bit UDS (xx=target, yy=source)")
	section("Key UDS services")
	table([]string{"SID", "Service"}, [][]string{
		{"0x10", "DiagnosticSessionControl"}, {"0x11", "ECUReset"}, {"0x22", "ReadDataByIdentifier"},
		{"0x27", "SecurityAccess (seed/key)"}, {"0x2E", "WriteDataByIdentifier"}, {"0x31", "RoutineControl"},
		{"0x34", "RequestDownload (reflash)"}, {"0x3E", "TesterPresent"},
	}, []string{cYellow, cWhite})
	section("Safety")
	hintMsg("OCANBus only reads captures — it never transmits on a bus.")
	hintMsg("Analyse traffic from your own vehicle or test bench, with authorisation.")
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Statistics", "Per-ID counts, period, DLC, bus load", moduleStats},
		{"2", cGreen, "Decode (DBC)", "Engineering values from a DBC file", moduleDecode},
		{"3", cGreen, "Anomaly Scan", "Flooding, injection, diagnostics, entropy", moduleAnomalies},
		{"4", cCyan, "Timing & Timeline", "Periods, jitter, ASCII bus timeline", moduleTiming},
		{"5", cCyan, "UDS / OBD-II", "Decode diagnostic services and PIDs", moduleUDS},
		{"6", cCyan, "ID Map", "Every arbitration ID and its role", moduleIDMap},
		{"7", cMagenta, "Load / Inspect DBC", "Parse a DBC and cache it", moduleLoadDBC},
		{"8", cMagenta, "Generate Demo", "Sample capture + DBC for testing", moduleDemo},
		{"9", cMagenta, "Reference", "Formats, diagnostic IDs, UDS, safety", moduleReference},
		{"S", cYellow, "Settings", "Bitrate, rows, flood threshold", moduleSettings},
		{"H", cYellow, "History", "View & search past analyses", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("CAPTURES (read-only)")
	h.Rows("candump:     (1684912.123) can0 123#DEADBEEF",
		"on screen:   can0  123   [4]  DE AD BE EF",
		"ASCII:       123#DEADBEEF   ·   29-bit: 18DAF110#02100300",
		"CSV:         SavvyCAN or time,id,ext,rtr,bus,len,d0..d7",
		"Record with:  candump -l can0   (SocketCAN)")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OCANBus --help",
		"OCANBus --file dump.log                  (statistics)",
		"OCANBus --file dump.log --anomalies --json",
		"OCANBus --file dump.log --dbc car.dbc --decode [--id 100]",
		"OCANBus --file dump.log --uds",
		"OCANBus --file dump.log --timeline       OCANBus --file dump.log --idmap",
		"OCANBus --dbc car.dbc --inspect-dbc",
		"OCANBus --demo out.log [--attack]        (also writes out.dbc)")
	h.End()
}
