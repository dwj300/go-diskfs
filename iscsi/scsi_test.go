package iscsi

import (
	"encoding/binary"
	"testing"
)

func TestSCSITestUnitReady(t *testing.T) {
	cdb := scsiTestUnitReady()
	if len(cdb) != 6 {
		t.Fatalf("expected 6-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpTestUnitReady {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpTestUnitReady, cdb[0])
	}
	// All other bytes should be zero
	for i := 1; i < 6; i++ {
		if cdb[i] != 0 {
			t.Errorf("byte %d: expected 0, got %d", i, cdb[i])
		}
	}
}

func TestSCSIInquiry(t *testing.T) {
	cdb := scsiInquiry(96)
	if len(cdb) != 6 {
		t.Fatalf("expected 6-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpInquiry {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpInquiry, cdb[0])
	}
	allocLen := binary.BigEndian.Uint16(cdb[3:5])
	if allocLen != 96 {
		t.Errorf("allocation length: expected 96, got %d", allocLen)
	}
}

func TestSCSIReadCapacity10(t *testing.T) {
	cdb := scsiReadCapacity10()
	if len(cdb) != 10 {
		t.Fatalf("expected 10-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpReadCapacity10 {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpReadCapacity10, cdb[0])
	}
}

func TestSCSIReadCapacity16(t *testing.T) {
	cdb := scsiReadCapacity16()
	if len(cdb) != 16 {
		t.Fatalf("expected 16-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpServiceAction {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpServiceAction, cdb[0])
	}
	if cdb[1] != saReadCapacity16 {
		t.Errorf("service action: expected 0x%02x, got 0x%02x", saReadCapacity16, cdb[1])
	}
	allocLen := binary.BigEndian.Uint32(cdb[10:14])
	if allocLen != 32 {
		t.Errorf("allocation length: expected 32, got %d", allocLen)
	}
}

func TestSCSIRead10(t *testing.T) {
	cdb := scsiRead10(1000, 50)
	if len(cdb) != 10 {
		t.Fatalf("expected 10-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpRead10 {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpRead10, cdb[0])
	}
	lba := binary.BigEndian.Uint32(cdb[2:6])
	if lba != 1000 {
		t.Errorf("LBA: expected 1000, got %d", lba)
	}
	xferLen := binary.BigEndian.Uint16(cdb[7:9])
	if xferLen != 50 {
		t.Errorf("transfer length: expected 50, got %d", xferLen)
	}
}

func TestSCSIWrite10(t *testing.T) {
	cdb := scsiWrite10(2000, 100)
	if len(cdb) != 10 {
		t.Fatalf("expected 10-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpWrite10 {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpWrite10, cdb[0])
	}
	lba := binary.BigEndian.Uint32(cdb[2:6])
	if lba != 2000 {
		t.Errorf("LBA: expected 2000, got %d", lba)
	}
	xferLen := binary.BigEndian.Uint16(cdb[7:9])
	if xferLen != 100 {
		t.Errorf("transfer length: expected 100, got %d", xferLen)
	}
}

func TestSCSIRead16(t *testing.T) {
	cdb := scsiRead16(0x100000000, 256)
	if len(cdb) != 16 {
		t.Fatalf("expected 16-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpRead16 {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpRead16, cdb[0])
	}
	lba := binary.BigEndian.Uint64(cdb[2:10])
	if lba != 0x100000000 {
		t.Errorf("LBA: expected 0x100000000, got 0x%x", lba)
	}
	xferLen := binary.BigEndian.Uint32(cdb[10:14])
	if xferLen != 256 {
		t.Errorf("transfer length: expected 256, got %d", xferLen)
	}
}

func TestSCSIWrite16(t *testing.T) {
	cdb := scsiWrite16(0x200000000, 512)
	if len(cdb) != 16 {
		t.Fatalf("expected 16-byte CDB, got %d", len(cdb))
	}
	if cdb[0] != scsiOpWrite16 {
		t.Errorf("opcode: expected 0x%02x, got 0x%02x", scsiOpWrite16, cdb[0])
	}
	lba := binary.BigEndian.Uint64(cdb[2:10])
	if lba != 0x200000000 {
		t.Errorf("LBA: expected 0x200000000, got 0x%x", lba)
	}
	xferLen := binary.BigEndian.Uint32(cdb[10:14])
	if xferLen != 512 {
		t.Errorf("transfer length: expected 512, got %d", xferLen)
	}
}

func TestParseReadCapacity10(t *testing.T) {
	data := make([]byte, 8)
	binary.BigEndian.PutUint32(data[0:4], 1023) // last LBA
	binary.BigEndian.PutUint32(data[4:8], 512)  // block size

	lastLBA, blockSize := parseReadCapacity10(data)
	if lastLBA != 1023 {
		t.Errorf("lastLBA: expected 1023, got %d", lastLBA)
	}
	if blockSize != 512 {
		t.Errorf("blockSize: expected 512, got %d", blockSize)
	}
}

func TestParseReadCapacity10MaxLBA(t *testing.T) {
	data := make([]byte, 8)
	binary.BigEndian.PutUint32(data[0:4], 0xffffffff) // indicates >2TB
	binary.BigEndian.PutUint32(data[4:8], 512)

	lastLBA, _ := parseReadCapacity10(data)
	if lastLBA != 0xffffffff {
		t.Errorf("lastLBA: expected 0xffffffff, got 0x%x", lastLBA)
	}
}

func TestParseReadCapacity16(t *testing.T) {
	data := make([]byte, 32)
	binary.BigEndian.PutUint64(data[0:8], 0x100000000) // last LBA > 2TB
	binary.BigEndian.PutUint32(data[8:12], 4096)       // block size

	lastLBA, blockSize := parseReadCapacity16(data)
	if lastLBA != 0x100000000 {
		t.Errorf("lastLBA: expected 0x100000000, got 0x%x", lastLBA)
	}
	if blockSize != 4096 {
		t.Errorf("blockSize: expected 4096, got %d", blockSize)
	}
}

func TestParseReadCapacityShortData(t *testing.T) {
	lastLBA10, blockSize10 := parseReadCapacity10([]byte{1, 2})
	if lastLBA10 != 0 || blockSize10 != 0 {
		t.Errorf("short data should return zeros")
	}

	lastLBA16, blockSize16 := parseReadCapacity16([]byte{1, 2})
	if lastLBA16 != 0 || blockSize16 != 0 {
		t.Errorf("short data should return zeros")
	}
}

func TestSCSIStatusString(t *testing.T) {
	tests := []struct {
		status scsiStatus
		want   string
	}{
		{scsiStatusGood, "GOOD"},
		{scsiStatusCheckCond, "CHECK CONDITION"},
		{scsiStatusBusy, "BUSY"},
		{scsiStatusReservConflict, "RESERVATION CONFLICT"},
		{scsiStatusTaskSetFull, "TASK SET FULL"},
		{scsiStatusACAActive, "ACA ACTIVE"},
		{scsiStatusTaskAborted, "TASK ABORTED"},
		{scsiStatus(0xFF), "UNKNOWN"},
	}

	for _, tt := range tests {
		if got := tt.status.String(); got != tt.want {
			t.Errorf("status 0x%02x: expected %q, got %q", byte(tt.status), tt.want, got)
		}
	}
}
