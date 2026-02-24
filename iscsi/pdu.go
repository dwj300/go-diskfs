// Package iscsi implements a pure-userland iSCSI initiator.
//
// It connects to remote iSCSI targets over TCP and issues SCSI block commands
// without any kernel involvement. The resulting Device type implements the
// util.File interface (io.ReaderAt + io.WriterAt + io.Seeker) so it can be
// used directly with go-diskfs filesystem implementations such as FAT32.
package iscsi

import (
	"encoding/binary"
	"fmt"
	"io"
)

// iSCSI opcode constants (initiator opcodes have bit 6 clear, target opcodes have bit 6 set).
const (
	// Initiator opcodes
	opNOPOut       uint8 = 0x00
	opSCSICommand  uint8 = 0x01
	opLoginRequest uint8 = 0x03
	opTextRequest  uint8 = 0x04
	opSCSIDataOut  uint8 = 0x05
	opLogoutReq    uint8 = 0x06

	// Target opcodes
	opNOPIn         uint8 = 0x20
	opSCSIResponse  uint8 = 0x21
	opLoginResponse uint8 = 0x23
	opTextResponse  uint8 = 0x24
	opSCSIDataIn    uint8 = 0x25
	opR2T           uint8 = 0x31
	opLogoutResp    uint8 = 0x26
	opReject        uint8 = 0x3f
)

// BHS flags
const (
	bhsFlagFinal    uint8 = 0x80
	bhsFlagContinue uint8 = 0x40
)

// SCSI command flags (byte 1 of BHS for SCSI Command PDU)
const (
	scsiAttrSimple  uint8 = 0x00
	scsiAttrOrdered uint8 = 0x01
	scsiAttrHQ      uint8 = 0x02
	scsiAttrACA     uint8 = 0x03

	scsiFlagRead  uint8 = 0x40
	scsiFlagWrite uint8 = 0x20
)

// bhsLen is the fixed length of the Basic Header Segment.
const bhsLen = 48

// bhs represents an iSCSI Basic Header Segment (48 bytes).
// All iSCSI PDUs begin with this fixed header.
type bhs struct {
	Opcode       uint8
	OpSpecific1  [3]byte // opcode-specific flags
	TotalAHSLen  uint8   // total AHS length in 4-byte words
	DataLen      [3]byte // data segment length (24-bit, big-endian)
	LUN          [8]byte
	InitTaskTag  uint32
	OpSpecific2  [28]byte // remaining opcode-specific fields
}

// pdu represents a complete iSCSI Protocol Data Unit.
type pdu struct {
	BHS  bhs
	Data []byte // data segment (may be nil)
}

// dataSegmentLength returns the data segment length from the BHS.
func (b *bhs) dataSegmentLength() int {
	return int(b.DataLen[0])<<16 | int(b.DataLen[1])<<8 | int(b.DataLen[2])
}

// setDataSegmentLength sets the 24-bit data segment length in the BHS.
func (b *bhs) setDataSegmentLength(n int) {
	b.DataLen[0] = byte(n >> 16)
	b.DataLen[1] = byte(n >> 8)
	b.DataLen[2] = byte(n)
}

// opSpecific2Uint32 reads a uint32 from opSpecific2 at the given offset.
func (b *bhs) opSpecific2Uint32(offset int) uint32 {
	return binary.BigEndian.Uint32(b.OpSpecific2[offset : offset+4])
}

// setOpSpecific2Uint32 writes a uint32 to opSpecific2 at the given offset.
func (b *bhs) setOpSpecific2Uint32(offset int, v uint32) {
	binary.BigEndian.PutUint32(b.OpSpecific2[offset:offset+4], v)
}

// Named accessors for common BHS fields. The layout of OpSpecific2 varies
// by opcode, but many fields share the same positions.

// statSN / expStatSN accessor at OpSpecific2[8:12] — used by most response/command PDUs.
func (b *bhs) statSN() uint32       { return b.opSpecific2Uint32(8) }
func (b *bhs) setStatSN(v uint32)   { b.setOpSpecific2Uint32(8, v) }
func (b *bhs) expStatSN() uint32    { return b.opSpecific2Uint32(8) }
func (b *bhs) setExpStatSN(v uint32) { b.setOpSpecific2Uint32(8, v) }

// cmdSN accessor at OpSpecific2[4:8]
func (b *bhs) cmdSN() uint32       { return b.opSpecific2Uint32(4) }
func (b *bhs) setCmdSN(v uint32)   { b.setOpSpecific2Uint32(4, v) }

// expCmdSN accessor at OpSpecific2[12:16]
func (b *bhs) expCmdSN() uint32     { return b.opSpecific2Uint32(12) }
func (b *bhs) setExpCmdSN(v uint32) { b.setOpSpecific2Uint32(12, v) }

// maxCmdSN accessor at OpSpecific2[16:20]
func (b *bhs) maxCmdSN() uint32     { return b.opSpecific2Uint32(16) }
func (b *bhs) setMaxCmdSN(v uint32) { b.setOpSpecific2Uint32(16, v) }

// SCSI-command–specific: expected data transfer length at OpSpecific2[0:4]
func (b *bhs) expectedDataXferLen() uint32    { return b.opSpecific2Uint32(0) }
func (b *bhs) setExpectedDataXferLen(v uint32) { b.setOpSpecific2Uint32(0, v) }

// Login-specific accessors
func (b *bhs) loginISID() [6]byte {
	var isid [6]byte
	copy(isid[:], b.OpSpecific2[0:6])
	return isid
}
func (b *bhs) setLoginISID(isid [6]byte) {
	copy(b.OpSpecific2[0:6], isid[:])
}
func (b *bhs) loginTSIH() uint16 {
	return binary.BigEndian.Uint16(b.OpSpecific2[6:8])
}
func (b *bhs) setLoginTSIH(v uint16) {
	binary.BigEndian.PutUint16(b.OpSpecific2[6:8], v)
}

// Login CmdSN at OpSpecific2[8:12] for login request
func (b *bhs) loginCmdSN() uint32       { return b.opSpecific2Uint32(8) }
func (b *bhs) setLoginCmdSN(v uint32)   { b.setOpSpecific2Uint32(8, v) }

// Login ExpStatSN at OpSpecific2[12:16] for login request
func (b *bhs) loginExpStatSN() uint32    { return b.opSpecific2Uint32(12) }
func (b *bhs) setLoginExpStatSN(v uint32) { b.setOpSpecific2Uint32(12, v) }

// Login response StatSN at OpSpecific2[8:12]
func (b *bhs) loginStatSN() uint32     { return b.opSpecific2Uint32(8) }

// Login response ExpCmdSN at OpSpecific2[12:16]
func (b *bhs) loginExpCmdSN() uint32   { return b.opSpecific2Uint32(12) }

// Login response MaxCmdSN at OpSpecific2[16:20]
func (b *bhs) loginMaxCmdSN() uint32   { return b.opSpecific2Uint32(16) }

// R2T-specific accessors
func (b *bhs) r2tTargetXferTag() uint32    { return b.opSpecific2Uint32(0) }
func (b *bhs) r2tR2TSN() uint32            { return b.opSpecific2Uint32(12) }
func (b *bhs) r2tBufferOffset() uint32     { return b.opSpecific2Uint32(16) }
func (b *bhs) r2tDesiredLength() uint32    { return b.opSpecific2Uint32(20) }

// DataOut-specific: target transfer tag at OpSpecific2[0:4]
func (b *bhs) setTargetXferTag(v uint32) { b.setOpSpecific2Uint32(0, v) }
func (b *bhs) targetXferTag() uint32     { return b.opSpecific2Uint32(0) }

// DataOut-specific: DataSN at OpSpecific2[12:16]
func (b *bhs) setDataSN(v uint32) { b.setOpSpecific2Uint32(12, v) }
func (b *bhs) dataSN() uint32     { return b.opSpecific2Uint32(12) }

// DataOut-specific: buffer offset at OpSpecific2[16:20]
func (b *bhs) setBufferOffset(v uint32) { b.setOpSpecific2Uint32(16, v) }
func (b *bhs) bufferOffset() uint32     { return b.opSpecific2Uint32(16) }

// DataIn-specific: residual count at OpSpecific2[24:28]
func (b *bhs) residualCount() uint32 { return b.opSpecific2Uint32(24) }

// encode writes the PDU to the writer, including padding the data segment to a 4-byte boundary.
func (p *pdu) encode(w io.Writer) error {
	// Set data segment length
	dataLen := len(p.Data)
	p.BHS.setDataSegmentLength(dataLen)

	// Serialize BHS to bytes
	var hdr [bhsLen]byte
	hdr[0] = p.BHS.Opcode
	copy(hdr[1:4], p.BHS.OpSpecific1[:])
	hdr[4] = p.BHS.TotalAHSLen
	hdr[5] = p.BHS.DataLen[0]
	hdr[6] = p.BHS.DataLen[1]
	hdr[7] = p.BHS.DataLen[2]
	copy(hdr[8:16], p.BHS.LUN[:])
	binary.BigEndian.PutUint32(hdr[16:20], p.BHS.InitTaskTag)
	copy(hdr[20:48], p.BHS.OpSpecific2[:])

	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("writing BHS: %v", err)
	}

	if dataLen > 0 {
		if _, err := w.Write(p.Data); err != nil {
			return fmt.Errorf("writing data segment: %v", err)
		}
		// Pad to 4-byte boundary
		pad := (4 - dataLen%4) % 4
		if pad > 0 {
			if _, err := w.Write(make([]byte, pad)); err != nil {
				return fmt.Errorf("writing data padding: %v", err)
			}
		}
	}
	return nil
}

// decodePDU reads a complete PDU from the reader.
func decodePDU(r io.Reader) (*pdu, error) {
	var hdr [bhsLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading BHS: %v", err)
	}

	p := &pdu{}
	p.BHS.Opcode = hdr[0]
	copy(p.BHS.OpSpecific1[:], hdr[1:4])
	p.BHS.TotalAHSLen = hdr[4]
	p.BHS.DataLen[0] = hdr[5]
	p.BHS.DataLen[1] = hdr[6]
	p.BHS.DataLen[2] = hdr[7]
	copy(p.BHS.LUN[:], hdr[8:16])
	p.BHS.InitTaskTag = binary.BigEndian.Uint32(hdr[16:20])
	copy(p.BHS.OpSpecific2[:], hdr[20:48])

	dataLen := p.BHS.dataSegmentLength()
	if dataLen > 0 {
		p.Data = make([]byte, dataLen)
		if _, err := io.ReadFull(r, p.Data); err != nil {
			return nil, fmt.Errorf("reading data segment: %v", err)
		}
		// Read and discard padding
		pad := (4 - dataLen%4) % 4
		if pad > 0 {
			if _, err := io.ReadFull(r, make([]byte, pad)); err != nil {
				return nil, fmt.Errorf("reading data padding: %v", err)
			}
		}
	}

	return p, nil
}

// loginStage constants (encoded in bits 2-3 of the login CSG/NSG byte).
const (
	loginStageSecurityNegotiation  uint8 = 0 // CSG/NSG = 0
	loginStageOperationalNegotiation uint8 = 1 // CSG/NSG = 1
	loginStageFullFeaturePhase     uint8 = 3 // CSG/NSG = 3
)

// makeLoginCSGNSG constructs the CSG/NSG flags byte for login PDUs.
// Transit bit (T) is bit 7, Continue bit (C) is bit 6.
// CSG is bits 3-2, NSG is bits 1-0.
func makeLoginCSGNSG(transit bool, csg, nsg uint8) byte {
	var b byte
	if transit {
		b |= 0x80 // T bit
	}
	b |= (csg & 0x03) << 2
	b |= (nsg & 0x03)
	return b
}

// parseLoginCSGNSG extracts transit, CSG, and NSG from the flags byte.
func parseLoginCSGNSG(b byte) (transit bool, csg, nsg uint8) {
	transit = b&0x80 != 0
	csg = (b >> 2) & 0x03
	nsg = b & 0x03
	return
}
