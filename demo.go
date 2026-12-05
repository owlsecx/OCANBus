package main

import (
	"fmt"
	"strings"
)

func demoCapture(withAttack bool) ([]byte, string) {
	var b strings.Builder
	t := 0.0
	emit := func(id uint32, data string) {
		b.WriteString(fmt.Sprintf("(%.6f) can0 %03X#%s\n", t, id, data))
	}
	ctr := 0
	for i := 0; i < 400; i++ {
		// 0x100 engine @10ms, 0x200 brake @20ms, 0x700 heartbeat @100ms
		rpm := 2000 + (i%50)*20
		emit(0x100, fmt.Sprintf("%02x%02x%02x%02x5000%02x00", rpm&0xff, rpm>>8, 0x17, 0x70, ctr&0xff))
		ctr++
		if i%2 == 0 {
			emit(0x200, "64000100")
		}
		if i%10 == 0 {
			emit(0x700, "05")
		}
		if withAttack && i >= 200 && i < 260 {
			// injected spoof frames on 0x100 between the genuine ones
			emit(0x100, "ffff00005000ff00")
		}
		if withAttack && i == 300 {
			// a UDS programming session + security access
			b.WriteString(fmt.Sprintf("(%.6f) can0 7E0#0210030000000000\n", t+0.001))
			b.WriteString(fmt.Sprintf("(%.6f) can0 7E8#0650030000000000\n", t+0.002))
			b.WriteString(fmt.Sprintf("(%.6f) can0 7E0#0227010000000000\n", t+0.003))
			b.WriteString(fmt.Sprintf("(%.6f) can0 7E8#0567011122334455\n", t+0.004))
		}
		t += 0.01
	}
	if withAttack {
		// a flood burst on 0x666
		for i := 0; i < 500; i++ {
			emit(0x666, "ffeeddccbbaa9988")
			t += 0.0002
		}
	}
	note := "clean"
	if withAttack {
		note = "with injection on 0x100, a flood on 0x666 and a UDS session"
	}
	return []byte(b.String()), note
}

func demoDBC() []byte {
	return []byte(`VERSION ""

BO_ 256 EngineData: 8 ECM
 SG_ EngineRPM : 0|16@1+ (0.25,0) [0|8000] "rpm" DASH
 SG_ VehicleSpeed : 16|16@1+ (0.01,0) [0|300] "km/h" DASH
 SG_ CoolantTemp : 32|8@1+ (1,-40) [-40|215] "degC" DASH
 SG_ AliveCounter : 56|8@1+ (1,0) [0|255] "" ECM

BO_ 512 BrakeData: 4 ABS
 SG_ BrakePressure : 0|16@1+ (0.1,0) [0|200] "bar" DASH
 SG_ ABSActive : 16|1@1+ (1,0) [0|1] "" DASH

BO_ 1792 Heartbeat: 1 GW
 SG_ NodeState : 0|8@1+ (1,0) [0|255] "" GW

VAL_ 512 ABSActive 0 "inactive" 1 "active" ;
`)
}
