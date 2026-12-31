package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OCANBus --file CAPTURE [ACTION] [OPTIONS]      (no arguments = interactive menu)")
	u.P("DEFENSIVE: reads capture files only; it never writes to a CAN bus.")
	u.H("Actions (default: statistics)")
	u.F("--stats", "Per-ID statistics and bus load")
	u.F("--anomalies", "Flooding / injection / diagnostic findings")
	u.F("--decode", "Decode signals (needs --dbc)")
	u.F("--uds", "Decode UDS / OBD-II diagnostic frames")
	u.F("--timeline", "ASCII bus timeline")
	u.F("--idmap", "List every arbitration ID")
	u.F("--inspect-dbc", "Summarise a DBC (with --dbc)")
	u.F("--demo OUT", "Write a sample capture (+ .dbc)")
	u.H("Options")
	u.F("--file PATH", "Capture file (candump / log / CSV)")
	u.F("--dbc PATH", "DBC database for dbcSignal decoding")
	u.F("--id HEX", "Filter --decode to one arbitration ID")
	u.F("--bitrate N", "Bus bitrate for load estimate (default 500000)")
	u.F("--attack", "Add attack traffic to --demo")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif .html")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --anomalies: 0 = clean, 3 = HIGH/CRITICAL findings.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		file, dbcPath, demo, idStr, saveFile                         string
		doStats, anomalies, decode, uds, timeline, idmap, inspectDBC bool
		attack, jsonOut, noCol, version, help                        bool
		bitrate                                                      int
	)
	fs.StringVar(&file, "file", "", "")
	fs.StringVar(&file, "f", "", "")
	fs.StringVar(&dbcPath, "dbc", "", "")
	fs.StringVar(&demo, "demo", "", "")
	fs.StringVar(&idStr, "id", "", "")
	fs.BoolVar(&doStats, "stats", false, "")
	fs.BoolVar(&anomalies, "anomalies", false, "")
	fs.BoolVar(&decode, "decode", false, "")
	fs.BoolVar(&uds, "uds", false, "")
	fs.BoolVar(&timeline, "timeline", false, "")
	fs.BoolVar(&idmap, "idmap", false, "")
	fs.BoolVar(&inspectDBC, "inspect-dbc", false, "")
	fs.BoolVar(&attack, "attack", false, "")
	fs.IntVar(&bitrate, "bitrate", 0, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&version, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if version {
		fmt.Println(appName, appVersion)
		return 0
	}
	if bitrate > 0 {
		CFG.Bitrate = bitrate
	}
	if demo != "" {
		cap, note := demoCapture(attack)
		dbcOut := strings.TrimSuffix(cleanPath(demo), filepath.Ext(demo)) + ".dbc"
		if dbcOut == cleanPath(demo) {
			return cliFail("--demo writes a capture and a .dbc next to it: give the capture another ending")
		}
		if err := os.WriteFile(cleanPath(demo), cap, 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		if err := os.WriteFile(dbcOut, demoDBC(), 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		r.AddHL("Capture", note)
		r.Add("DBC", dbcOut)
		return cliFinish(r, nil, jsonOut, saveFile)
	}
	var d *dbc
	if dbcPath != "" {
		f, err := os.Open(cleanPath(dbcPath))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		d, err = parseDBC(f)
		f.Close()
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		cache.dbc = d
	}
	if inspectDBC {
		if d == nil {
			return cliFail("--inspect-dbc needs --dbc PATH")
		}
		r := newReport("DBC Inspect", dbcPath)
		r.AddHL("Messages", strconv.Itoa(len(d.Messages)))
		var rows [][]string
		for _, id := range d.Order {
			m := d.Messages[id]
			rows = append(rows, []string{fmt.Sprintf("%X", id), m.Name, strconv.Itoa(m.DLC), strconv.Itoa(len(m.Signals))})
		}
		r.SetTable([]string{"ID", "Message", "DLC", "Signals"}, rows)
		return cliFinish(r, nil, jsonOut, saveFile)
	}
	if file == "" && len(pos) > 0 {
		file = pos[0]
	}
	if file == "" {
		return cliFail("--file CAPTURE is required")
	}
	frames, ff, err := loadCapture(cleanPath(file))
	if err != nil {
		return cliFinish(nil, err, jsonOut, "")
	}
	st := analyzeFrames(frames)
	_ = ff
	switch {
	case anomalies:
		r := newReport("CAN Anomaly Scan", file)
		r.AddHL("Frames", groupDigits(int64(st.Frames)))
		r.Add("Unique IDs", strconv.Itoa(len(st.IDs)))
		detectAnomalies(frames, st, d, r)
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	case decode:
		if d == nil {
			return cliFail("--decode needs --dbc PATH")
		}
		var filter uint32
		hasFilter := false
		if idStr != "" {
			v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(idStr), "0x"), 16, 32)
			if err != nil {
				return cliFail("invalid --id")
			}
			filter, hasFilter = uint32(v), true
		}
		return cliFinish(decodeReport(frames, d, file, filter, hasFilter), nil, jsonOut, saveFile)
	case uds:
		return cliFinish(udsReport(frames, file), nil, jsonOut, saveFile)
	case timeline:
		return cliFinish(timelineReport(frames, st, file), nil, jsonOut, saveFile)
	case idmap:
		return cliFinish(idMapReport(st, d, file), nil, jsonOut, saveFile)
	default:
		return cliFinish(statsReport(frames, st, d, file), nil, jsonOut, saveFile)
	}
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
