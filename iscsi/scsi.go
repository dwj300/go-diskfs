package iscsi

import "encoding/binary"

// SCSI operation codes
const (
	scsiOpTestUnitReady  byte = 0x00
	scsiOpInquiry        byte = 0x12
	scsiOpReadCapacity10 byte = 0x25
	scsiOpRead10         byte = 0x28
	scsiOpWrite10        byte = 0x2a
	scsiOpRead16         byte = 0x88
	scsiOpWrite16        byte = 0x8a
	scsiOpServiceAction  byte = 0x9e // used for READ CAPACITY(16)

	// Service action for READ CAPACITY(16)
	saReadCapacity16 byte = 0x10
)

// scsiTestUnitReady builds a 6-byte TEST UNIT READY CDB.
func scsiTestUnitReady() []byte {
	cdb := make([]byte, 6)
	cdb[0] = scsiOpTestUnitReady
	return cdb
}

// scsiInquiry builds a 6-byte INQUIRY CDB requesting allocLen bytes.
func scsiInquiry(allocLen uint16) []byte {
	cdb := make([]byte, 6)
	cdb[0] = scsiOpInquiry
	binary.BigEndian.PutUint16(cdb[3:5], allocLen)
	return cdb
}

// scsiReadCapacity10 builds a 10-byte READ CAPACITY(10) CDB.
// Returns 8 bytes: 4-byte LBA of last block + 4-byte block size.
func scsiReadCapacity10() []byte {
	cdb := make([]byte, 10)
	cdb[0] = scsiOpReadCapacity10
	return cdb
}

// scsiReadCapacity16 builds a 16-byte READ CAPACITY(16) CDB (via SERVICE ACTION IN).
// Returns 32 bytes: 8-byte LBA of last block + 4-byte block size + extras.
func scsiReadCapacity16() []byte {
	cdb := make([]byte, 16)
	cdb[0] = scsiOpServiceAction
	cdb[1] = saReadCapacity16
	// allocation length = 32 bytes
	binary.BigEndian.PutUint32(cdb[10:14], 32)
	return cdb
}

// scsiRead10 builds a 10-byte READ(10) CDB.
// lba is the starting logical block address, xferLen is the number of blocks.
func scsiRead10(lba uint32, xferLen uint16) []byte {
	cdb := make([]byte, 10)
	cdb[0] = scsiOpRead10
	binary.BigEndian.PutUint32(cdb[2:6], lba)
	binary.BigEndian.PutUint16(cdb[7:9], xferLen)
	return cdb
}

// scsiWrite10 builds a 10-byte WRITE(10) CDB.
func scsiWrite10(lba uint32, xferLen uint16) []byte {
	cdb := make([]byte, 10)
	cdb[0] = scsiOpWrite10
	binary.BigEndian.PutUint32(cdb[2:6], lba)
	binary.BigEndian.PutUint16(cdb[7:9], xferLen)
	return cdb
}

// scsiRead16 builds a 16-byte READ(16) CDB for large LUN support.
func scsiRead16(lba uint64, xferLen uint32) []byte {
	cdb := make([]byte, 16)
	cdb[0] = scsiOpRead16
	binary.BigEndian.PutUint64(cdb[2:10], lba)
	binary.BigEndian.PutUint32(cdb[10:14], xferLen)
	return cdb
}

// scsiWrite16 builds a 16-byte WRITE(16) CDB for large LUN support.
func scsiWrite16(lba uint64, xferLen uint32) []byte {
	cdb := make([]byte, 16)
	cdb[0] = scsiOpWrite16
	binary.BigEndian.PutUint64(cdb[2:10], lba)
	binary.BigEndian.PutUint32(cdb[10:14], xferLen)
	return cdb
}

// parseSCSIStatus interprets the SCSI status byte from the response.
type scsiStatus byte

const (
	scsiStatusGood          scsiStatus = 0x00
	scsiStatusCheckCond     scsiStatus = 0x02
	scsiStatusConditionMet  scsiStatus = 0x04
	scsiStatusBusy          scsiStatus = 0x08
	scsiStatusReservConflict scsiStatus = 0x18
	scsiStatusTaskSetFull   scsiStatus = 0x28
	scsiStatusACAActive     scsiStatus = 0x30
	scsiStatusTaskAborted   scsiStatus = 0x40
)

func (s scsiStatus) String() string {
	switch s {
	case scsiStatusGood:
		return "GOOD"
	case scsiStatusCheckCond:
		return "CHECK CONDITION"
	case scsiStatusConditionMet:
		return "CONDITION MET"
	case scsiStatusBusy:
		return "BUSY"
	case scsiStatusReservConflict:
		return "RESERVATION CONFLICT"
	case scsiStatusTaskSetFull:
		return "TASK SET FULL"
	case scsiStatusACAActive:
		return "ACA ACTIVE"
	case scsiStatusTaskAborted:
		return "TASK ABORTED"
	default:
		return "UNKNOWN"
	}
}

// parseReadCapacity10 parses the 8-byte response from READ CAPACITY(10).
// Returns lastLBA and blockSize.
func parseReadCapacity10(data []byte) (lastLBA uint32, blockSize uint32) {
	if len(data) < 8 {
		return 0, 0
	}
	lastLBA = binary.BigEndian.Uint32(data[0:4])
	blockSize = binary.BigEndian.Uint32(data[4:8])
	return
}

// parseReadCapacity16 parses the 32-byte response from READ CAPACITY(16).
// Returns lastLBA and blockSize.
func parseReadCapacity16(data []byte) (lastLBA uint64, blockSize uint32) {
	if len(data) < 12 {
		return 0, 0
	}
	lastLBA = binary.BigEndian.Uint64(data[0:8])
	blockSize = binary.BigEndian.Uint32(data[8:12])
	return
}
