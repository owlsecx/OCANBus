package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	appName    = "OCANBus"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "CAN Bus Capture & Analysis Lab"
	appModules = "Decode │ DBC │ Statistics │ Anomalies │ Timing │ UDS/OBD-II"
	bannerWord = "OCANBUS"
)

type Config struct {
	Bitrate    int    `json:"bitrate"`
	Rows       int    `json:"table_rows"`
	FloodPct   int    `json:"flood_percent"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Bitrate: 500000, Rows: 60, FloodPct: 45,
		SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	if c.Bitrate < 1000 || c.Bitrate > 10000000 {
		c.Bitrate = 500000
	}
	c.Rows = max(10, min(c.Rows, 5000))
	c.FloodPct = max(10, min(c.FloodPct, 95))
}

func toolSettings() []setting {
	return []setting{
		{"Bus bitrate (bit/s)", func() string { return groupDigits(int64(CFG.Bitrate)) }, func() {
			CFG.Bitrate = askInt("Bitrate (e.g. 125000, 250000, 500000, 1000000)", CFG.Bitrate, 1000, 10000000)
		}},
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 5000)
		}},
		{"Flooding threshold %", func() string { return strconv.Itoa(CFG.FloodPct) }, func() {
			CFG.FloodPct = askInt("Flood threshold (one ID's share of the bus)", CFG.FloodPct, 10, 95)
		}},
	}
}

type frame struct {
	T     float64 // seconds (relative or absolute)
	ID    uint32
	Ext   bool // 29-bit
	RTR   bool
	FD    bool
	DLC   int
	Data  []byte
	Iface string
}

func (f frame) idStr() string {
	if f.Ext {
		return fmt.Sprintf("%08X", f.ID)
	}
	return fmt.Sprintf("%03X", f.ID)
}

func isExtendedID(id uint32, raw string) bool {
	return id > 0x7FF || len(strings.TrimLeft(raw, "0")) > 3
}
