package main

import (
	"fmt"
)

var udsServices = map[byte]string{
	0x10: "DiagnosticSessionControl", 0x11: "ECUReset", 0x14: "ClearDiagnosticInformation",
	0x19: "ReadDTCInformation", 0x22: "ReadDataByIdentifier", 0x23: "ReadMemoryByAddress",
	0x27: "SecurityAccess", 0x28: "CommunicationControl", 0x2E: "WriteDataByIdentifier",
	0x2F: "InputOutputControlByIdentifier", 0x31: "RoutineControl", 0x34: "RequestDownload",
	0x35: "RequestUpload", 0x36: "TransferData", 0x37: "RequestTransferExit",
	0x3D: "WriteMemoryByAddress", 0x3E: "TesterPresent", 0x85: "ControlDTCSetting",
}

var udsNRC = map[byte]string{
	0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
	0x13: "incorrectMessageLengthOrInvalidFormat", 0x22: "conditionsNotCorrect",
	0x24: "requestSequenceError", 0x31: "requestOutOfRange", 0x33: "securityAccessDenied",
	0x35: "invalidKey", 0x36: "exceedNumberOfAttempts", 0x37: "requiredTimeDelayNotExpired",
	0x78: "responsePending", 0x7E: "subFunctionNotSupportedInActiveSession", 0x7F: "serviceNotSupportedInActiveSession",
}

var obdPIDs = map[byte]string{
	0x00: "PIDs supported 01-20", 0x01: "Monitor status", 0x04: "Engine load", 0x05: "Coolant temp",
	0x0C: "Engine RPM", 0x0D: "Vehicle speed", 0x0F: "Intake air temp", 0x10: "MAF rate",
	0x11: "Throttle position", 0x1C: "OBD standard", 0x2F: "Fuel level", 0x31: "Distance since clear",
	0x33: "Barometric pressure", 0x42: "Control module voltage", 0x5C: "Oil temp",
}

// decodeUDS turns a UDS/OBD payload into a human string.
func decodeUDS(id uint32, data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	// ISO-TP single frame: high nibble 0 = SF, low nibble = length
	pci := data[0]
	var pdu []byte
	switch pci >> 4 {
	case 0x0:
		n := int(pci & 0x0F)
		if n == 0 || n+1 > len(data) {
			return "", false
		}
		pdu = data[1 : 1+n]
	case 0x1:
		pdu = data[2:] // first frame of a multi-frame message
	default:
		return "", false
	}
	if len(pdu) == 0 {
		return "", false
	}
	sid := pdu[0]
	diag := id == 0x7DF || (id >= 0x7E0 && id <= 0x7EF) || (id >= 0x18DA0000)
	switch {
	case sid == 0x7F && len(pdu) >= 3:
		return fmt.Sprintf("UDS negative response to %s: %s", svcName(pdu[1]), nrc(pdu[2])), true
	case sid == 0x41 && len(pdu) >= 2: // OBD mode 01 response
		return fmt.Sprintf("OBD-II current data: %s", obdName(pdu[1])), true
	case sid == 0x01 && len(pdu) >= 2 && diag:
		return fmt.Sprintf("OBD-II request mode 01: %s", obdName(pdu[1])), true
	case sid&0x40 != 0:
		if n, ok := udsServices[sid&^0x40]; ok {
			return "UDS positive response: " + n, true
		}
	default:
		if n, ok := udsServices[sid]; ok {
			extra := ""
			if sid == 0x27 && len(pdu) >= 2 {
				if pdu[1]%2 == 1 {
					extra = fmt.Sprintf(" (requestSeed, level %d)", pdu[1])
				} else {
					extra = fmt.Sprintf(" (sendKey, level %d)", pdu[1])
				}
			}
			if sid == 0x10 && len(pdu) >= 2 {
				extra = " (session " + map[byte]string{1: "default", 2: "programming", 3: "extended", 4: "safety"}[pdu[1]] + ")"
			}
			return "UDS request: " + n + extra, true
		}
	}
	return "", false
}

func svcName(b byte) string {
	if n, ok := udsServices[b]; ok {
		return n
	}
	return fmt.Sprintf("service 0x%02X", b)
}

func nrc(b byte) string {
	if n, ok := udsNRC[b]; ok {
		return n
	}
	return fmt.Sprintf("NRC 0x%02X", b)
}

func obdName(b byte) string {
	if n, ok := obdPIDs[b]; ok {
		return n
	}
	return fmt.Sprintf("PID 0x%02X", b)
}

func isDiagID(id uint32) bool {
	return id == 0x7DF || (id >= 0x700 && id <= 0x7FF) || (id >= 0x18DA0000 && id <= 0x18DBFFFF)
}
