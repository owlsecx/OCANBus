// OCANBus — CAN bus capture analyzer.
//
// Reads a CAN capture (candump / log) you already collected, decodes signals
// against a DBC subset, parses UDS / OBD-II exchanges, computes per-ID
// statistics and flags anomalies. Offline and read-only — it never touches a
// CAN interface or transmits any frame.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
