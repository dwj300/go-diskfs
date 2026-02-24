package iscsi

import (
	"bytes"
	"testing"
)

func TestBHSDataSegmentLength(t *testing.T) {
	var b bhs

	// Test zero
	b.setDataSegmentLength(0)
	if got := b.dataSegmentLength(); got != 0 {
		t.Errorf("expected 0, got %d", got)
	}

	// Test small value
	b.setDataSegmentLength(256)
	if got := b.dataSegmentLength(); got != 256 {
		t.Errorf("expected 256, got %d", got)
	}

	// Test max 24-bit value
	b.setDataSegmentLength(0xFFFFFF)
	if got := b.dataSegmentLength(); got != 0xFFFFFF {
		t.Errorf("expected %d, got %d", 0xFFFFFF, got)
	}

	// Test multi-byte value
	b.setDataSegmentLength(65536)
	if got := b.dataSegmentLength(); got != 65536 {
		t.Errorf("expected 65536, got %d", got)
	}
}

func TestBHSOpSpecific2Uint32(t *testing.T) {
	var b bhs

	b.setOpSpecific2Uint32(0, 0x12345678)
	if got := b.opSpecific2Uint32(0); got != 0x12345678 {
		t.Errorf("expected 0x12345678, got 0x%08x", got)
	}

	b.setOpSpecific2Uint32(4, 42)
	if got := b.opSpecific2Uint32(4); got != 42 {
		t.Errorf("expected 42, got %d", got)
	}

	// Ensure no clobbering
	if got := b.opSpecific2Uint32(0); got != 0x12345678 {
		t.Errorf("clobbered: expected 0x12345678, got 0x%08x", got)
	}
}

func TestBHSSequenceNumberAccessors(t *testing.T) {
	var b bhs

	b.setCmdSN(100)
	if got := b.cmdSN(); got != 100 {
		t.Errorf("CmdSN: expected 100, got %d", got)
	}

	b.setExpStatSN(200)
	if got := b.expStatSN(); got != 200 {
		t.Errorf("ExpStatSN: expected 200, got %d", got)
	}

	b.setExpCmdSN(300)
	if got := b.expCmdSN(); got != 300 {
		t.Errorf("ExpCmdSN: expected 300, got %d", got)
	}

	b.setMaxCmdSN(400)
	if got := b.maxCmdSN(); got != 400 {
		t.Errorf("MaxCmdSN: expected 400, got %d", got)
	}
}

func TestBHSLoginAccessors(t *testing.T) {
	var b bhs

	isid := [6]byte{0x40, 0x01, 0x02, 0x03, 0x04, 0x05}
	b.setLoginISID(isid)
	if got := b.loginISID(); got != isid {
		t.Errorf("ISID: expected %v, got %v", isid, got)
	}

	b.setLoginTSIH(0x1234)
	if got := b.loginTSIH(); got != 0x1234 {
		t.Errorf("TSIH: expected 0x1234, got 0x%04x", got)
	}

	b.setLoginCmdSN(500)
	if got := b.loginCmdSN(); got != 500 {
		t.Errorf("LoginCmdSN: expected 500, got %d", got)
	}

	b.setLoginExpStatSN(600)
	if got := b.loginExpStatSN(); got != 600 {
		t.Errorf("LoginExpStatSN: expected 600, got %d", got)
	}
}

func TestPDUEncodeDecode(t *testing.T) {
	tests := []struct {
		name string
		pdu  pdu
	}{
		{
			name: "no data",
			pdu: pdu{
				BHS: bhs{
					Opcode:      opNOPOut,
					InitTaskTag: 42,
				},
			},
		},
		{
			name: "with data",
			pdu: pdu{
				BHS: bhs{
					Opcode:      opLoginRequest,
					InitTaskTag: 1,
				},
				Data: []byte("InitiatorName=iqn.test\x00TargetName=iqn.target\x00"),
			},
		},
		{
			name: "data needing padding",
			pdu: pdu{
				BHS: bhs{
					Opcode:      opTextRequest,
					InitTaskTag: 99,
				},
				Data: []byte("AB"), // 2 bytes → needs 2 bytes padding
			},
		},
		{
			name: "data aligned to 4 bytes",
			pdu: pdu{
				BHS: bhs{
					Opcode:      opSCSICommand,
					InitTaskTag: 7,
				},
				Data: []byte("ABCD"), // 4 bytes → no padding needed
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tt.pdu.encode(&buf); err != nil {
				t.Fatalf("encode: %v", err)
			}

			decoded, err := decodePDU(&buf)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			// Verify opcode
			if decoded.BHS.Opcode != tt.pdu.BHS.Opcode {
				t.Errorf("opcode: expected 0x%02x, got 0x%02x", tt.pdu.BHS.Opcode, decoded.BHS.Opcode)
			}

			// Verify task tag
			if decoded.BHS.InitTaskTag != tt.pdu.BHS.InitTaskTag {
				t.Errorf("task tag: expected %d, got %d", tt.pdu.BHS.InitTaskTag, decoded.BHS.InitTaskTag)
			}

			// Verify data
			if !bytes.Equal(decoded.Data, tt.pdu.Data) {
				t.Errorf("data: expected %q, got %q", tt.pdu.Data, decoded.Data)
			}
		})
	}
}

func TestPDUEncodeDataLength(t *testing.T) {
	p := pdu{
		BHS: bhs{
			Opcode:      opSCSICommand,
			InitTaskTag: 1,
		},
		Data: make([]byte, 65536),
	}

	var buf bytes.Buffer
	if err := p.encode(&buf); err != nil {
		t.Fatalf("encode: %v", err)
	}

	decoded, err := decodePDU(&buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if len(decoded.Data) != 65536 {
		t.Errorf("data length: expected 65536, got %d", len(decoded.Data))
	}
}

func TestPDUEncodePreservesOpSpecific(t *testing.T) {
	p := pdu{
		BHS: bhs{
			Opcode: opSCSICommand,
		},
	}
	p.BHS.OpSpecific1 = [3]byte{0xAA, 0xBB, 0xCC}
	p.BHS.InitTaskTag = 0xDDEEFF00
	p.BHS.LUN = [8]byte{0, 1, 0, 0, 0, 0, 0, 0}
	p.BHS.setCmdSN(12345)
	p.BHS.setExpStatSN(67890)

	var buf bytes.Buffer
	if err := p.encode(&buf); err != nil {
		t.Fatalf("encode: %v", err)
	}

	decoded, err := decodePDU(&buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if decoded.BHS.OpSpecific1 != p.BHS.OpSpecific1 {
		t.Errorf("OpSpecific1: expected %v, got %v", p.BHS.OpSpecific1, decoded.BHS.OpSpecific1)
	}
	if decoded.BHS.LUN != p.BHS.LUN {
		t.Errorf("LUN: expected %v, got %v", p.BHS.LUN, decoded.BHS.LUN)
	}
	if decoded.BHS.cmdSN() != 12345 {
		t.Errorf("CmdSN: expected 12345, got %d", decoded.BHS.cmdSN())
	}
	if decoded.BHS.expStatSN() != 67890 {
		t.Errorf("ExpStatSN: expected 67890, got %d", decoded.BHS.expStatSN())
	}
}

func TestLoginCSGNSG(t *testing.T) {
	tests := []struct {
		transit bool
		csg     uint8
		nsg     uint8
	}{
		{false, 0, 0},
		{true, 0, 1},
		{true, 1, 3},
		{false, 1, 0},
		{true, 3, 3},
	}

	for _, tt := range tests {
		b := makeLoginCSGNSG(tt.transit, tt.csg, tt.nsg)
		gotTransit, gotCSG, gotNSG := parseLoginCSGNSG(b)
		if gotTransit != tt.transit || gotCSG != tt.csg || gotNSG != tt.nsg {
			t.Errorf("makeLoginCSGNSG(%v, %d, %d) roundtrip: got (%v, %d, %d)",
				tt.transit, tt.csg, tt.nsg, gotTransit, gotCSG, gotNSG)
		}
	}
}
