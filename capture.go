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
	reCandump = regexp.MustCompile(`^\((\d+\.\d+)\)\s+(\S+)\s+([0-9A-Fa-f]+)#(#[0-9A-Fa-f])?([0-9A-Fa-f]*)(R\d*)?$`)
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
		return buildFrame(t, m[2], m[3], m[4], m[5], m[6] != ""), true
	}
	if m := reLog.FindStringSubmatch(s); m != nil {
		t, _ := strconv.ParseFloat(m[1], 64)
		return buildFrame(t, m[2], m[3], m[4], m[5], false), true
	}
	if m := reAscii.FindStringSubmatch(s); m != nil {
		return buildFrame(0, "can0", m[1], "", m[2], false), true
	}
	// SavvyCAN / generic CSV: time,id,ext,rtr,dir,bus,len,d0..d7
	if strings.Contains(s, ",") {
		if f, ok := parseCSVLine(s); ok {
			return f, true
		}
	}
	return frame{}, false
}

func buildFrame(t float64, iface, idHex, fdMark, dataHex string, rtr bool) frame {
	id, _ := strconv.ParseUint(idHex, 16, 32)
	f := frame{T: t, ID: uint32(id), Ext: isExtendedID(uint32(id), idHex), RTR: rtr, Iface: iface}
	if fdMark != "" {
		f.FD = true
	}
	if b, err := hex.DecodeString(dataHex); err == nil {
		f.Data = b
	}
	f.DLC = len(f.Data)
	return f
}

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
		idRaw := strings.TrimPrefix(strings.ToLower(get("id", "canid", "arbid")), "0x")
		id, _ := strconv.ParseUint(idRaw, 16, 32)
		f.ID = uint32(id)
		f.Ext = strings.EqualFold(get("extended", "ext", "ide"), "true") || get("extended", "ext") == "1" || isExtendedID(f.ID, idRaw)
		f.RTR = strings.EqualFold(get("rtr", "remote"), "true") || get("rtr") == "1"
		data := get("data", "bytes")
		if data == "" { // d0..d7 columns
			var sb strings.Builder
			for i := 0; i < 64; i++ {
				v := get(fmt.Sprintf("d%d", i), fmt.Sprintf("b%d", i), fmt.Sprintf("byte%d", i))
				if v == "" {
					break
				}
				n, _ := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(v), "0x"), 16, 8)
				sb.WriteString(fmt.Sprintf("%02x", n))
			}
			data = sb.String()
		}
		data = strings.ReplaceAll(strings.ReplaceAll(data, " ", ""), "0x", "")
		f.Data, _ = hex.DecodeString(data)
		f.DLC = len(f.Data)
		return f, f.ID != 0 || len(f.Data) > 0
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
		if fr, ok := parseLine(line); ok {
			frames = append(frames, fr)
			parsed++
			switch {
			case strings.HasPrefix(strings.TrimSpace(line), "("):
				fmts["candump"] = true
			case strings.Contains(line, ","):
				fmts["csv"] = true
			case strings.Contains(line, "#"):
				fmts["log/ascii"] = true
			}
		}
	}
	if len(frames) == 0 {
		return nil, "", fmt.Errorf("no CAN frames parsed from %d lines (expected candump, candump -L, ID#DATA or CSV)", total)
	}
	var fl []string
	for k := range fmts {
		fl = append(fl, k)
	}
	sort.Strings(fl)
	return frames, strings.Join(fl, "+"), nil
}
