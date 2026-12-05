package main

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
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
	reBO  = regexp.MustCompile(`^BO_\s+(\d+)\s+(\w+)\s*:\s*(\d+)\s+(\w+)`)
	reSG  = regexp.MustCompile(`^\s*SG_\s+(\w+)\s*(?:(\w+)\s*)?:\s*(\d+)\|(\d+)@([01])([+-])\s*\(([^,]+),([^)]+)\)\s*\[([^|]*)\|([^\]]*)\]\s*"([^"]*)"\s*(.*)$`)
	reVAL = regexp.MustCompile(`^VAL_\s+(\d+)\s+(\w+)\s+(.*);`)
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
				Scale: scale, Offset: offset, Min: mn, Max: mx, Unit: m[11], Values: map[int64]string{}}
			if sig.Scale == 0 {
				sig.Scale = 1
			}
			if r := strings.TrimSpace(m[12]); r != "" && r != "Vector__XXX" {
				sig.Receivers = strings.Fields(r)
			}
			cur.Signals = append(cur.Signals, sig)
			continue
		}
		if m := reVAL.FindStringSubmatch(line); m != nil {
			raw, _ := strconv.ParseUint(m[1], 10, 32)
			msg := d.Messages[uint32(raw)&0x1FFFFFFF]
			if msg == nil {
				continue
			}
			toks := strings.Fields(m[3])
			for i := 0; i+1 < len(toks); i += 2 {
				v, err := strconv.ParseInt(toks[i], 10, 64)
				if err != nil {
					break
				}
				label := strings.Trim(toks[i+1], `"`)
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
