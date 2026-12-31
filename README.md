<h1 align="center">🦉 OCANBus</h1>

<p align="center"><b>CAN Bus Capture Analyzer</b><br/>
candump/log reader · DBC signal decode · UDS / OBD-II · per-ID stats · anomaly scan</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCANBus/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only captures from a bus you own or are authorised to test. OCANBus never writes to a CAN bus. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCANBus is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCANBus analyses a recorded CAN bus capture (candump / log / CSV). It computes
per-arbitration-ID statistics and bus load, decodes signals against a DBC
database, parses UDS / OBD-II diagnostic exchanges, draws an ASCII timeline, and
flags anomalies such as flooding, injection and suspicious diagnostic sessions.

---

## 💭 Why I built this

Car-hacking write-ups make it look easy, but a raw `candump` log is thousands of
near-identical lines and the interesting part — a flood, an injected frame, a
diagnostic session that shouldn't be there — is buried. Real decoding needs a
DBC and UDS knowledge most quick scripts skip. I wanted one offline analyzer
that takes the log I captured, decodes the signals, understands UDS/OBD-II, and
points at the anomalies, without ever touching the bus itself. That is OCANBus.

---

## ✨ Features

- Reads candump / log / CSV captures
- **Per-ID statistics** and bus-load estimate (configurable bitrate)
- **DBC** subset parser + signal decoding (filter by arbitration ID)
- **UDS / OBD-II** diagnostic frame decoding
- **Anomaly engine** — flooding, injection, diagnostic findings
- ASCII **timeline** and full **ID map**
- Sample capture (+ `.dbc`) generator, optionally with attack traffic
- Reports: TXT / JSON / Markdown / CSV / SARIF / HTML; interactive menu + CLI
- `--anomalies` exits `3` on HIGH/CRITICAL (CI-friendly)
- Reads what `candump` prints on the screen too, SavvyCAN files, several buses in one capture
- DBC files with multiplexed and floating-point signals

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCANBus` from the
[v2.0.0 release](https://github.com/owlsecx/OCANBus/releases/tag/v2.0.0):

```bash
chmod +x OCANBus
./OCANBus
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCANBus.git
cd OCANBus
go build -o OCANBus .
./OCANBus
```

---

## 🚀 Usage

```bash
OCANBus                                     # interactive menu
OCANBus --demo capture.log                  # write a sample capture + .dbc
OCANBus --file capture.log --stats --json
OCANBus --file capture.log --anomalies
OCANBus --file capture.log --decode --dbc vehicle.dbc
OCANBus --file capture.log --uds

OCANBus --file capture.log --anomalies --save bus.html   # one self-contained page
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
anomaly.go
app.go
banner.go
capture.go
cli.go
config.go
dbc.go
demo.go
doc.go
engines.go
format.go
help.go
html.go
input.go
main.go
report_html.go
modules.go
settings.go
signals.go
statistics.go
uds.go
ui.go
```

---

## 🔍 Transparency

OCANBus is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCANBus/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
