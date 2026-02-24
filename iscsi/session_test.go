package iscsi

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// mockTarget is a minimal iSCSI target that handles login and basic SCSI commands
// for testing purposes. It simulates a 1MB disk with 512-byte blocks.
type mockTarget struct {
	listener  net.Listener
	data      []byte // simulated disk storage
	blockSize uint32
}

const mockDiskSize = 1024 * 1024 // 1MB
const mockBlockSize = 512

func newMockTarget(t *testing.T) *mockTarget {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mt := &mockTarget{
		listener:  l,
		data:      make([]byte, mockDiskSize),
		blockSize: mockBlockSize,
	}
	go mt.serve(t)
	return mt
}

func (mt *mockTarget) addr() string {
	return mt.listener.Addr().String()
}

func (mt *mockTarget) close() {
	mt.listener.Close()
}

func (mt *mockTarget) serve(t *testing.T) {
	for {
		conn, err := mt.listener.Accept()
		if err != nil {
			return // listener closed
		}
		go mt.handleConn(t, conn)
	}
}

func (mt *mockTarget) handleConn(t *testing.T, conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 256*1024)
	var statSN uint32 = 1

	for {
		req, err := decodePDU(reader)
		if err != nil {
			return // connection closed
		}

		switch req.BHS.Opcode & 0x3f {
		case opLoginRequest & 0x3f:
			// Send login response
			resp := &pdu{}
			resp.BHS.Opcode = opLoginResponse
			resp.BHS.OpSpecific1[0] = makeLoginCSGNSG(true, loginStageOperationalNegotiation, loginStageFullFeaturePhase)
			resp.BHS.OpSpecific1[1] = 0 // status class: success
			resp.BHS.OpSpecific1[2] = 0 // status detail: success
			resp.BHS.InitTaskTag = req.BHS.InitTaskTag

			// Set TSIH
			resp.BHS.setLoginTSIH(0x0001)
			// Set login response sequence numbers: StatSN, ExpCmdSN, MaxCmdSN
			resp.BHS.setOpSpecific2Uint32(8, statSN) // StatSN
			statSN++
			resp.BHS.setOpSpecific2Uint32(12, req.BHS.loginCmdSN()) // ExpCmdSN
			resp.BHS.setOpSpecific2Uint32(16, req.BHS.loginCmdSN()+10) // MaxCmdSN

			// Echo negotiated params
			respParams := map[string]string{
				"HeaderDigest":             "None",
				"DataDigest":               "None",
				"MaxRecvDataSegmentLength":  "65536",
				"MaxBurstLength":            "262144",
				"FirstBurstLength":          "65536",
				"InitialR2T":               "Yes",
				"ImmediateData":            "Yes",
				"MaxConnections":           "1",
				"DataPDUInOrder":           "Yes",
				"DataSequenceInOrder":      "Yes",
				"ErrorRecoveryLevel":       "0",
				"MaxOutstandingR2T":        "1",
				"DefaultTime2Wait":         "2",
				"DefaultTime2Retain":       "0",
			}
			resp.Data = encodeTextParams(respParams)

			if err := resp.encode(conn); err != nil {
				t.Errorf("mock: writing login response: %v", err)
				return
			}

		case opSCSICommand & 0x3f:
			mt.handleSCSICommand(t, conn, reader, req, &statSN)

		case opLogoutReq & 0x3f:
			resp := &pdu{}
			resp.BHS.Opcode = opLogoutResp
			resp.BHS.InitTaskTag = req.BHS.InitTaskTag
			resp.BHS.setStatSN(statSN)
			statSN++
			resp.BHS.setExpCmdSN(req.BHS.cmdSN() + 1)
			resp.BHS.setMaxCmdSN(req.BHS.cmdSN() + 10)
			resp.encode(conn)
			return

		case opNOPOut & 0x3f:
			// ignore

		default:
			return
		}
	}
}

func (mt *mockTarget) handleSCSICommand(t *testing.T, conn net.Conn, reader *bufio.Reader, req *pdu, statSN *uint32) {
	// Extract CDB from OpSpecific2[12:28]
	cdb := req.BHS.OpSpecific2[12:28]
	opcode := cdb[0]

	isWrite := req.BHS.OpSpecific1[0]&scsiFlagWrite != 0
	xferLen := req.BHS.expectedDataXferLen()

	switch opcode {
	case scsiOpReadCapacity10:
		// Send Data-In with capacity info
		respData := make([]byte, 8)
		lastLBA := uint32(len(mt.data)/int(mt.blockSize)) - 1
		binary.BigEndian.PutUint32(respData[0:4], lastLBA)
		binary.BigEndian.PutUint32(respData[4:8], mt.blockSize)

		dataIn := &pdu{}
		dataIn.BHS.Opcode = opSCSIDataIn
		dataIn.BHS.OpSpecific1[0] = 0x01 // S bit = status included
		dataIn.BHS.OpSpecific1[2] = byte(scsiStatusGood)
		dataIn.BHS.InitTaskTag = req.BHS.InitTaskTag
		dataIn.BHS.setStatSN(*statSN)
		*statSN++
		dataIn.BHS.setExpCmdSN(req.BHS.cmdSN() + 1)
		dataIn.BHS.setMaxCmdSN(req.BHS.cmdSN() + 10)
		dataIn.BHS.setBufferOffset(0)
		dataIn.BHS.setDataSN(0)
		dataIn.Data = respData

		if err := dataIn.encode(conn); err != nil {
			t.Errorf("mock: writing read capacity response: %v", err)
		}

	case scsiOpRead10:
		lba := binary.BigEndian.Uint32(cdb[2:6])
		blocks := binary.BigEndian.Uint16(cdb[7:9])
		offset := int(lba) * int(mt.blockSize)
		readLen := int(blocks) * int(mt.blockSize)

		if offset+readLen > len(mt.data) {
			readLen = len(mt.data) - offset
		}

		respData := mt.data[offset : offset+readLen]

		// Send data in chunks of maxRecvDataSegmentLength
		const maxChunk = 65536
		sent := 0
		var dataSN uint32

		for sent < len(respData) {
			chunk := len(respData) - sent
			if chunk > maxChunk {
				chunk = maxChunk
			}

			dataIn := &pdu{}
			dataIn.BHS.Opcode = opSCSIDataIn
			dataIn.BHS.InitTaskTag = req.BHS.InitTaskTag

			isLast := sent+chunk >= len(respData)
			if isLast {
				dataIn.BHS.OpSpecific1[0] = 0x01 // S bit
				dataIn.BHS.OpSpecific1[2] = byte(scsiStatusGood)
				dataIn.BHS.setStatSN(*statSN)
				*statSN++
				dataIn.BHS.setExpCmdSN(req.BHS.cmdSN() + 1)
				dataIn.BHS.setMaxCmdSN(req.BHS.cmdSN() + 10)
			}

			dataIn.BHS.setBufferOffset(uint32(sent))
			dataIn.BHS.setDataSN(dataSN)
			dataIn.Data = respData[sent : sent+chunk]
			dataSN++

			if err := dataIn.encode(conn); err != nil {
				t.Errorf("mock: writing data-in: %v", err)
				return
			}
			sent += chunk
		}

	case scsiOpWrite10:
		lba := binary.BigEndian.Uint32(cdb[2:6])
		offset := int(lba) * int(mt.blockSize)

		// Collect immediate data from command PDU
		writeOffset := 0
		if len(req.Data) > 0 {
			copy(mt.data[offset:], req.Data)
			writeOffset += len(req.Data)
		}

		// If more data needed, send R2T
		if isWrite && uint32(writeOffset) < xferLen {
			r2t := &pdu{}
			r2t.BHS.Opcode = opR2T
			r2t.BHS.InitTaskTag = req.BHS.InitTaskTag
			r2t.BHS.setStatSN(*statSN)
			*statSN++
			r2t.BHS.setExpCmdSN(req.BHS.cmdSN() + 1)

			// R2T-specific fields
			r2t.BHS.setOpSpecific2Uint32(0, 0x00000001)                   // target transfer tag
			r2t.BHS.setOpSpecific2Uint32(12, 0)                           // R2TSN
			r2t.BHS.setOpSpecific2Uint32(16, uint32(writeOffset))         // buffer offset
			r2t.BHS.setOpSpecific2Uint32(20, xferLen-uint32(writeOffset)) // desired data length

			if err := r2t.encode(conn); err != nil {
				t.Errorf("mock: writing R2T: %v", err)
				return
			}

			// Receive Data-Out PDUs
			remaining := int(xferLen) - writeOffset
			for remaining > 0 {
				dataOut, err := decodePDU(reader)
				if err != nil {
					t.Errorf("mock: reading data-out: %v", err)
					return
				}

				bufOff := dataOut.BHS.bufferOffset()
				copy(mt.data[offset+int(bufOff):], dataOut.Data)
				remaining -= len(dataOut.Data)
			}
		}

		// Send SCSI response
		resp := &pdu{}
		resp.BHS.Opcode = opSCSIResponse
		resp.BHS.OpSpecific1[0] = byte(scsiStatusGood) // status
		resp.BHS.InitTaskTag = req.BHS.InitTaskTag
		resp.BHS.setStatSN(*statSN)
		*statSN++
		resp.BHS.setExpCmdSN(req.BHS.cmdSN() + 1)
		resp.BHS.setMaxCmdSN(req.BHS.cmdSN() + 10)

		if err := resp.encode(conn); err != nil {
			t.Errorf("mock: writing SCSI response: %v", err)
		}

	case scsiOpTestUnitReady:
		resp := &pdu{}
		resp.BHS.Opcode = opSCSIResponse
		resp.BHS.OpSpecific1[0] = byte(scsiStatusGood)
		resp.BHS.InitTaskTag = req.BHS.InitTaskTag
		resp.BHS.setStatSN(*statSN)
		*statSN++
		resp.BHS.setExpCmdSN(req.BHS.cmdSN() + 1)
		resp.BHS.setMaxCmdSN(req.BHS.cmdSN() + 10)
		resp.encode(conn)
	}
}

func TestSessionLoginAndReadCapacity(t *testing.T) {
	mt := newMockTarget(t)
	defer mt.close()

	sess, err := newSession(mt.addr(), DefaultInitiatorName, "iqn.test:target", 0)
	if err != nil {
		t.Fatalf("newSession: %v", err)
	}
	defer sess.close()

	blockSize, blockCount, err := sess.readCapacity()
	if err != nil {
		t.Fatalf("readCapacity: %v", err)
	}

	expectedBlocks := uint64(mockDiskSize / mockBlockSize)
	if blockSize != mockBlockSize {
		t.Errorf("blockSize: expected %d, got %d", mockBlockSize, blockSize)
	}
	if blockCount != expectedBlocks {
		t.Errorf("blockCount: expected %d, got %d", expectedBlocks, blockCount)
	}
}

func TestSessionReadBlocks(t *testing.T) {
	mt := newMockTarget(t)
	defer mt.close()

	// Write known data into mock storage
	for i := range mt.data {
		mt.data[i] = byte(i % 256)
	}

	sess, err := newSession(mt.addr(), DefaultInitiatorName, "iqn.test:target", 0)
	if err != nil {
		t.Fatalf("newSession: %v", err)
	}
	defer sess.close()

	data, err := sess.readBlocks(0, 2, mockBlockSize)
	if err != nil {
		t.Fatalf("readBlocks: %v", err)
	}

	if len(data) != 2*mockBlockSize {
		t.Fatalf("expected %d bytes, got %d", 2*mockBlockSize, len(data))
	}

	// Verify data matches
	for i := 0; i < len(data); i++ {
		if data[i] != byte(i%256) {
			t.Errorf("byte %d: expected %d, got %d", i, byte(i%256), data[i])
			break
		}
	}
}

func TestSessionWriteBlocks(t *testing.T) {
	mt := newMockTarget(t)
	defer mt.close()

	sess, err := newSession(mt.addr(), DefaultInitiatorName, "iqn.test:target", 0)
	if err != nil {
		t.Fatalf("newSession: %v", err)
	}
	defer sess.close()

	// Write a pattern
	writeData := make([]byte, mockBlockSize*2)
	for i := range writeData {
		writeData[i] = 0xAB
	}

	err = sess.writeBlocks(10, writeData, mockBlockSize)
	if err != nil {
		t.Fatalf("writeBlocks: %v", err)
	}

	// Verify in mock storage
	offset := 10 * mockBlockSize
	for i := 0; i < len(writeData); i++ {
		if mt.data[offset+i] != 0xAB {
			t.Errorf("mock storage byte %d: expected 0xAB, got 0x%02x", offset+i, mt.data[offset+i])
			break
		}
	}
}

func TestDialAndDevice(t *testing.T) {
	mt := newMockTarget(t)
	defer mt.close()

	dev, err := Dial(mt.addr(), "iqn.test:target", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer dev.Close()

	if dev.BlockSize() != mockBlockSize {
		t.Errorf("BlockSize: expected %d, got %d", mockBlockSize, dev.BlockSize())
	}

	expectedCapacity := int64(mockDiskSize)
	if dev.Capacity() != expectedCapacity {
		t.Errorf("Capacity: expected %d, got %d", expectedCapacity, dev.Capacity())
	}
}

func TestDeviceReadWriteRoundtrip(t *testing.T) {
	mt := newMockTarget(t)
	defer mt.close()

	dev, err := Dial(mt.addr(), "iqn.test:target", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer dev.Close()

	// Write aligned data
	writeData := make([]byte, 1024)
	for i := range writeData {
		writeData[i] = byte(i % 251) // prime number to avoid alignment coincidences
	}

	n, err := dev.WriteAt(writeData, 0)
	if err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if n != len(writeData) {
		t.Errorf("WriteAt: expected %d, got %d", len(writeData), n)
	}

	// Read it back
	readData := make([]byte, 1024)
	n, err = dev.ReadAt(readData, 0)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if n != len(readData) {
		t.Errorf("ReadAt: expected %d, got %d", len(readData), n)
	}

	for i := range readData {
		if readData[i] != writeData[i] {
			t.Errorf("byte %d: expected %d, got %d", i, writeData[i], readData[i])
			break
		}
	}
}

func TestDeviceSeekIntegration(t *testing.T) {
	mt := newMockTarget(t)
	defer mt.close()

	dev, err := Dial(mt.addr(), "iqn.test:target", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer dev.Close()

	// Seek to end to get size
	size, err := dev.Seek(0, io.SeekEnd)
	if err != nil {
		t.Fatalf("Seek: %v", err)
	}
	if size != int64(mockDiskSize) {
		t.Errorf("Seek to end: expected %d, got %d", mockDiskSize, size)
	}

	// Seek back to start
	pos, err := dev.Seek(0, io.SeekStart)
	if err != nil {
		t.Fatalf("Seek: %v", err)
	}
	if pos != 0 {
		t.Errorf("Seek to start: expected 0, got %d", pos)
	}
}

func TestDeviceOffsetRead(t *testing.T) {
	mt := newMockTarget(t)
	defer mt.close()

	// Set up known data pattern
	for i := range mt.data {
		mt.data[i] = byte(i % 256)
	}

	dev, err := Dial(mt.addr(), "iqn.test:target", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer dev.Close()

	// Read at an offset that's not block-aligned
	offset := int64(1024 + 100) // block 2, offset 100 within block
	buf := make([]byte, 50)
	n, err := dev.ReadAt(buf, offset)
	if err != nil {
		t.Fatalf("ReadAt at offset %d: %v", offset, err)
	}
	if n != 50 {
		t.Errorf("ReadAt: expected 50 bytes, got %d", n)
	}

	for i := 0; i < 50; i++ {
		expected := byte((int(offset) + i) % 256)
		if buf[i] != expected {
			t.Errorf("byte %d: expected %d, got %d", i, expected, buf[i])
			break
		}
	}
}
