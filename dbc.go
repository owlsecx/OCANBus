package main

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type dbcSignal struct {
	Name      string
	Start     int
	Len       int
	Motorola  bool
	Signed    bool
	Scale     float64
	Offset    float64
	Min, Max  float64
	Unit      string
	Receivers []string
	Values    map[int64]string
	Mux       bool // this signal selects which others are present
	MuxID     int  // present only when the selector has this value, -1 = always
	Float     int  // 32 or 64: an IEEE number
}

type message struct {
	ID      uint32
	Ext     bool
	Name    string
	DLC     int
	Sender  string
	Signals []dbcSignal
}

type dbc struct {
	Messages map[uint32]*message
	Order    []uint32
}

var (
	reBO    = regexp.MustCompile(`^BO_\s+(\d+)\s+(\w+)\s*:\s*(\d+)\s+(\w+)`)
	reSG    = regexp.MustCompile(`^\s*SG_\s+(\w+)\s*(?:(\w+)\s*)?:\s*(\d+)\|(\d+)@([01])([+-])\s*\(([^,]+),([^)]+)\)\s*\[([^|]*)\|([^\]]*)\]\s*"([^"]*)"\s*(.*)$`)
	reVAL   = regexp.MustCompile(`^VAL_\s+(\d+)\s+(\w+)\s+(.*);`)
	reLabel = regexp.MustCompile(`(-?\d+)\s+"([^"]*)"`)
	reFloat = regexp.MustCompile(`^SIG_VALTYPE_\s+(\d+)\s+(\w+)\s*:?\s*([12])\s*;`)
)

func parseDBC(r io.Reader) (*dbc, error) {
	d := &dbc{Messages: map[uint32]*message{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var cur *message
	for sc.Scan() {
		line := sc.Text()
		if m := reBO.FindStringSubmatch(line); m != nil {
			raw, _ := strconv.ParseUint(m[1], 10, 32)
			id := uint32(raw)
			if m[2] == "VECTOR__INDEPENDENT_SIG_MSG" { // a store for unused signals, no message
				cur = &message{}
				continue
			}
			ext := id&0x80000000 != 0
			id &= 0x1FFFFFFF
			dlc, _ := strconv.Atoi(m[3])
			cur = &message{ID: id, Ext: ext, Name: m[2], DLC: dlc, Sender: m[4]}
			d.Messages[id] = cur
			d.Order = append(d.Order, id)
			continue
		}
		if m := reSG.FindStringSubmatch(line); m != nil && cur != nil {
			start, _ := strconv.Atoi(m[3])
			length, _ := strconv.Atoi(m[4])
			scale, _ := strconv.ParseFloat(strings.TrimSpace(m[7]), 64)
			offset, _ := strconv.ParseFloat(strings.TrimSpace(m[8]), 64)
			mn, _ := strconv.ParseFloat(strings.TrimSpace(m[9]), 64)
			mx, _ := strconv.ParseFloat(strings.TrimSpace(m[10]), 64)
			sig := dbcSignal{Name: m[1], Start: start, Len: length, Motorola: m[5] == "0", Signed: m[6] == "-",
				Scale: scale, Offset: offset, Min: mn, Max: mx, Unit: latin(m[11]), Values: map[int64]string{}, MuxID: -1}
			if m[2] == "M" {
				sig.Mux = true
			} else if strings.HasPrefix(m[2], "m") {
				if v, err := strconv.Atoi(strings.TrimSuffix(m[2][1:], "M")); err == nil {
					sig.MuxID = v
				}
			}
			if sig.Scale == 0 {
				sig.Scale = 1
			}
			if r := strings.TrimSpace(m[12]); r != "" && r != "Vector__XXX" {
				sig.Receivers = strings.Fields(r)
			}
			cur.Signals = append(cur.Signals, sig)
			continue
		}
		if m := reFloat.FindStringSubmatch(line); m != nil {
			raw, _ := strconv.ParseUint(m[1], 10, 32)
			if msg := d.Messages[uint32(raw)&0x1FFFFFFF]; msg != nil {
				for si := range msg.Signals {
					if msg.Signals[si].Name == m[2] {
						msg.Signals[si].Float = map[string]int{"1": 32, "2": 64}[m[3]]
					}
				}
			}
			continue
		}
		if m := reVAL.FindStringSubmatch(line); m != nil {
			raw, _ := strconv.ParseUint(m[1], 10, 32)
			msg := d.Messages[uint32(raw)&0x1FFFFFFF]
			if msg == nil {
				continue
			}
			for _, l := range reLabel.FindAllStringSubmatch(m[3], -1) {
				v, err := strconv.ParseInt(l[1], 10, 64)
				if err != nil {
					break
				}
				label := latin(l[2])
				for si := range msg.Signals {
					if msg.Signals[si].Name == m[2] {
						msg.Signals[si].Values[v] = label
					}
				}
			}
		}
	}
	if len(d.Messages) == 0 {
		return nil, errors.New("no BO_ message definitions found — is this a .dbc file?")
	}
	return d, sc.Err()
}

// latin turns text of an old DBC file (one byte per character) into UTF-8.
func latin(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}
