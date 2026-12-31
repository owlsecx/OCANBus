package main

import (
	"bufio"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reCandump = regexp.MustCompile(`^\((\d+\.\d+)\)\s+(\S+)\s+([0-9A-Fa-f]+)#(#[0-9A-Fa-f])?([0-9A-Fa-f]*)(R\d*)?(?:\s+[RT])?$`)
	reConsole = regexp.MustCompile(`^(?:\((\d+\.\d+)\)\s+)?(\S+)\s+(?:[TR]X\s+[-B]\s+[-E]\s+)?([0-9A-Fa-f]{3,8})\s+\[(\d+)\]\s*((?:[0-9A-Fa-f]{2}(?:\s+|$))*|remote request\s*)(?:'.*')?$`)
	reLog     = regexp.MustCompile(`^(\d+\.\d+)\s+(\S+)\s+([0-9A-Fa-f]+)#(#[0-9A-Fa-f])?([0-9A-Fa-f]*)$`)
	reAscii   = regexp.MustCompile(`^([0-9A-Fa-f]+)#([0-9A-Fa-f]*)$`)
)

// parseLine reads one capture line in any supported text format.
func parseLine(line string) (frame, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
		return frame{}, false
	}
	if m := reCandump.FindStringSubmatch(s); m != nil {
		t, _ := strconv.ParseFloat(m[1], 64)
		return buildFrame(t, m[2], m[3], m[4], m[5], m[6])
	}
	if m := reLog.FindStringSubmatch(s); m != nil {
		t, _ := strconv.ParseFloat(m[1], 64)
		return buildFrame(t, m[2], m[3], m[4], m[5], "")
	}
	if m := reAscii.FindStringSubmatch(s); m != nil {
		return buildFrame(0, "can0", m[1], "", m[2], "")
	}
	if m := reConsole.FindStringSubmatch(s); m != nil { // what candump prints on the screen
		t, _ := strconv.ParseFloat(m[1], 64)
		rtr, fd, data := "", "", strings.Join(strings.Fields(m[5]), "")
		if strings.HasPrefix(m[5], "remote") {
			rtr, data = "R"+m[4], ""
		} else if n, _ := strconv.Atoi(m[4]); n*2 != len(data) {
			return frame{}, false
		} else if len(m[4]) == 2 { // [08] is a CAN FD frame, [8] a classic one
			fd = "##"
		}
		return buildFrame(t, m[2], m[3], fd, data, rtr)
	}
	// SavvyCAN / generic CSV: time,id,ext,rtr,dir,bus,len,d0..d7
	if strings.Contains(s, ",") {
		if f, ok := parseCSVLine(s); ok {
			return f, true
		}
	}
	return frame{}, false
}

func buildFrame(t float64, iface, idHex, fdMark, dataHex, rtr string) (frame, bool) {
	id, _ := strconv.ParseUint(idHex, 16, 32)
	f := frame{T: t, ID: uint32(id) & 0x1FFFFFFF, Ext: id > 0x7FF || len(idHex) > 3, RTR: rtr != "", Iface: iface}
	f.Err = id&0x20000000 != 0 // an error message of the CAN controller, no ID on the bus
	if fdMark != "" {
		f.FD = true
	}
	b, err := hex.DecodeString(dataHex)
	if err != nil || len(b) > 64 {
		return f, false
	}
	f.Data, f.DLC = b, len(b)
	if len(rtr) > 1 {
		f.DLC, _ = strconv.Atoi(rtr[1:])
	}
	return f, true
}

// skippedLines and errorFrames belong to the capture that was read last.
var skippedLines, errorFrames int

var csvHeaderSeen bool

var csvCols map[string]int

func parseCSVLine(s string) (frame, bool) {
	rec, err := csv.NewReader(strings.NewReader(s)).Read()
	if err != nil || len(rec) < 3 {
		return frame{}, false
	}
	low := strings.ToLower(rec[0])
	if strings.Contains(low, "time") || strings.Contains(low, "id") && !isHexish(rec[1]) {
		csvCols = map[string]int{}
		for i, h := range rec {
			csvCols[strings.ToLower(strings.TrimSpace(h))] = i
		}
		csvHeaderSeen = true
		return frame{}, false
	}
	get := func(keys ...string) string {
		for _, k := range keys {
			if i, ok := csvCols[k]; ok && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
		}
		return ""
	}
	var f frame
	if csvHeaderSeen {
		tv := get("time", "timestamp", "time stamp")
		f.T, _ = strconv.ParseFloat(tv, 64)
		if _, ok := csvCols["time stamp"]; ok && !strings.Contains(tv, ".") {
			f.T /= 1e6 // SavvyCAN counts microseconds
		}
		f.Iface = get("bus", "channel", "interface")
		idRaw := strings.TrimPrefix(strings.ToLower(get("id", "canid", "arbid")), "0x")
		id, err := strconv.ParseUint(idRaw, 16, 32)
		if err != nil {
			return f, false
		}
		f.ID = uint32(id) & 0x1FFFFFFF
		f.Ext = strings.EqualFold(get("extended", "ext", "ide"), "true") || get("extended", "ext") == "1" || f.ID > 0x7FF
		f.RTR = strings.EqualFold(get("rtr", "remote"), "true") || get("rtr") == "1"
		data := get("data", "bytes")
		if data == "" { // d0..d7 columns
			var sb strings.Builder
			first := 1 // SavvyCAN counts d1..d8, others d0..d7
			for _, k := range []string{"d0", "b0", "byte0"} {
				if _, ok := csvCols[k]; ok {
					first = 0
				}
			}
			for i := first; i < first+64; i++ {
				v := get(fmt.Sprintf("d%d", i), fmt.Sprintf("b%d", i), fmt.Sprintf("byte%d", i))
				if v == "" {
					break
				}
				n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(v), "0x"), 16, 8)
				if err != nil {
					return f, false
				}
				sb.WriteString(fmt.Sprintf("%02x", n))
			}
			data = sb.String()
		}
		data = strings.ReplaceAll(strings.ReplaceAll(data, " ", ""), "0x", "")
		if f.Data, err = hex.DecodeString(data); err != nil {
			return f, false
		}
		f.DLC = len(f.Data)
		return f, true
	}
	return frame{}, false
}

func isHexish(s string) bool {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	return s != "" && strings.Trim(s, "0123456789abcdef") == ""
}

func loadCapture(path string) ([]frame, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	csvHeaderSeen, csvCols = false, nil
	skippedLines, errorFrames = 0, 0
	var frames []frame
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	total, parsed := 0, 0
	fmts := map[string]bool{}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		total++
		header := csvHeaderSeen
		fr, ok := parseLine(line)
		if ok && fr.Err {
			errorFrames++
			continue
		}
		if !ok && header == csvHeaderSeen && !strings.HasPrefix(strings.TrimSpace(line), "#") && !strings.HasPrefix(strings.TrimSpace(line), "//") {
			skippedLines++
		}
		if ok {
			frames = append(frames, fr)
			parsed++
			switch {
			case strings.HasPrefix(strings.TrimSpace(line), "("):
				fmts["candump"] = true
			case strings.Contains(line, ","):
				fmts["csv"] = true
			case strings.Contains(line, "["):
				fmts["candump screen"] = true
			case strings.Contains(line, "#"):
				fmts["log/ascii"] = true
			}
		}
	}
	if len(frames) == 0 {
		return nil, "", fmt.Errorf("no CAN frames parsed from %d lines (expected candump, candump -L, ID#DATA or CSV)", total)
	}
	if err := sc.Err(); err != nil {
		return nil, "", fmt.Errorf("the capture could not be read to its end: %v", err)
	}
	var fl []string
	for k := range fmts {
		fl = append(fl, k)
	}
	sort.Strings(fl)
	return frames, strings.Join(fl, "+"), nil
}

// captureNotes says what of the capture is not in the numbers.
func captureNotes(r *Report, st *stats) {
	if skippedLines > 0 {
		r.Note(fmt.Sprintf("%d line(s) are damaged or in an unknown format and were left out.", skippedLines))
	}
	if errorFrames > 0 {
		r.Add("Error frames", strconv.Itoa(errorFrames))
	}
	if st != nil && st.Span <= 0 {
		r.Note("No time stamps: bus load, gaps and injected frames could not be checked.")
	}
}
