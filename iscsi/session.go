package iscsi

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
)

// session represents an iSCSI session with a single connection to a target.
type session struct {
	conn   net.Conn
	reader *bufio.Reader

	// Negotiated parameters
	params loginParams

	// LUN to use for SCSI commands
	lun uint8

	// Sequence numbers
	cmdSN    uint32
	expCmdSN uint32
	maxCmdSN uint32
	expStatSN uint32

	// Task tag counter
	taskTag uint32

	// ISID for this session
	isid [6]byte

	// TSIH assigned by target during login
	tsih uint16

	mu sync.Mutex
}

// newSession establishes a TCP connection to the target, performs login,
// and returns a ready-to-use session.
func newSession(address, initiatorName, targetName string, lun uint8) (*session, error) {
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", address, err)
	}

	s := &session{
		conn:   conn,
		reader: bufio.NewReaderSize(conn, 256*1024),
		lun:    lun,
		params: defaultLoginParams(),
		cmdSN:  1,
	}

	// Generate a random ISID
	s.isid[0] = 0x40 // OUI format, type = random
	if _, err := rand.Read(s.isid[1:]); err != nil {
		conn.Close()
		return nil, fmt.Errorf("generating ISID: %w", err)
	}

	if err := s.login(initiatorName, targetName); err != nil {
		conn.Close()
		return nil, fmt.Errorf("login: %w", err)
	}

	return s, nil
}

// nextTaskTag returns the next initiator task tag, incrementing the counter.
func (s *session) nextTaskTag() uint32 {
	s.taskTag++
	return s.taskTag
}

// encodeLUN encodes a LUN number into the 8-byte LUN field per SAM-2.
func (s *session) encodeLUN() [8]byte {
	var lun [8]byte
	// Single-level LUN: byte 0 = address method (00) | lun high bits, byte 1 = lun low bits
	lun[1] = s.lun
	return lun
}

// send sends a PDU over the connection.
func (s *session) send(p *pdu) error {
	return p.encode(s.conn)
}

// recv reads one PDU from the connection.
func (s *session) recv() (*pdu, error) {
	return decodePDU(s.reader)
}

// login performs the iSCSI login phase.
func (s *session) login(initiatorName, targetName string) error {
	params := buildLoginRequestParams(initiatorName, targetName)
	data := encodeTextParams(params)

	p := &pdu{}
	p.BHS.Opcode = opLoginRequest | bhsFlagFinal // immediate delivery
	// Transit=1, CSG=OperationalNegotiation, NSG=FullFeaturePhase
	p.BHS.OpSpecific1[0] = makeLoginCSGNSG(true, loginStageOperationalNegotiation, loginStageFullFeaturePhase)
	p.BHS.OpSpecific1[1] = 0 // version-max = 0
	p.BHS.OpSpecific1[2] = 0 // version-min = 0
	p.BHS.InitTaskTag = s.nextTaskTag()
	p.BHS.setLoginISID(s.isid)
	p.BHS.setLoginTSIH(0) // 0 for new session
	p.BHS.setLoginCmdSN(s.cmdSN)
	p.BHS.setLoginExpStatSN(0)
	p.Data = data

	if err := s.send(p); err != nil {
		return fmt.Errorf("sending login request: %w", err)
	}

	resp, err := s.recv()
	if err != nil {
		return fmt.Errorf("receiving login response: %w", err)
	}

	if resp.BHS.Opcode&0x3f != opLoginResponse&0x3f {
		return fmt.Errorf("expected login response (opcode 0x%02x), got 0x%02x", opLoginResponse, resp.BHS.Opcode)
	}

	// Check login status
	statusClass := resp.BHS.OpSpecific1[1]
	statusDetail := resp.BHS.OpSpecific1[2]
	if statusClass != 0 {
		return fmt.Errorf("login failed: %s", loginStatusString(statusClass, statusDetail))
	}

	// Check transit to FFP
	transit, _, nsg := parseLoginCSGNSG(resp.BHS.OpSpecific1[0])
	if !transit || nsg != loginStageFullFeaturePhase {
		return fmt.Errorf("login did not transition to full feature phase (transit=%v, nsg=%d)", transit, nsg)
	}

	// Save TSIH and sequence numbers
	s.tsih = resp.BHS.loginTSIH()
	s.expStatSN = resp.BHS.loginStatSN() + 1
	s.expCmdSN = resp.BHS.loginExpCmdSN()
	s.maxCmdSN = resp.BHS.loginMaxCmdSN()
	s.cmdSN = s.expCmdSN

	// Parse negotiated parameters
	if len(resp.Data) > 0 {
		respParams := decodeTextParams(resp.Data)
		if err := applyNegotiatedParams(&s.params, respParams); err != nil {
			return fmt.Errorf("applying negotiated params: %w", err)
		}
	}

	return nil
}

// scsiCommand sends a SCSI command and collects the response data.
// cdb is the SCSI CDB, writeData is data to send (for writes), expectLen is
// the expected response data length (for reads).
// Returns the response data and SCSI status.
func (s *session) scsiCommand(cdb []byte, writeData []byte, expectLen uint32) ([]byte, scsiStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tag := s.nextTaskTag()
	isWrite := len(writeData) > 0

	p := &pdu{}
	p.BHS.Opcode = opSCSICommand
	p.BHS.Opcode |= bhsFlagFinal // final PDU
	p.BHS.InitTaskTag = tag
	p.BHS.LUN = s.encodeLUN()

	// Set flags: task attributes (simple) + read/write flags
	var flags uint8 = scsiAttrSimple
	if expectLen > 0 {
		flags |= scsiFlagRead
	}
	if isWrite {
		flags |= scsiFlagWrite
	}
	p.BHS.OpSpecific1[0] = flags

	// Expected data transfer length
	if expectLen > 0 {
		p.BHS.setExpectedDataXferLen(expectLen)
	} else if isWrite {
		p.BHS.setExpectedDataXferLen(uint32(len(writeData)))
	}

	// Copy CDB into OpSpecific2 — for SCSI Command PDUs, the CDB starts at
	// BHS byte 32, which is OpSpecific2 offset 12.
	// Actually: BHS layout for SCSI Command:
	//   bytes 0-3: opcode + flags
	//   bytes 4-7: AHS len + data segment len
	//   bytes 8-15: LUN
	//   bytes 16-19: Initiator Task Tag
	//   bytes 20-23: Expected Data Transfer Length  -> OpSpecific2[0:4]
	//   bytes 24-27: CmdSN                          -> OpSpecific2[4:8]
	//   bytes 28-31: ExpStatSN                      -> OpSpecific2[8:12]
	//   bytes 32-47: CDB (16 bytes)                 -> OpSpecific2[12:28]
	copy(p.BHS.OpSpecific2[12:28], cdb)

	// Sequence numbers
	p.BHS.setCmdSN(s.cmdSN)
	p.BHS.setExpStatSN(s.expStatSN)
	s.cmdSN++

	// For writes with ImmediateData, attach data to the command PDU
	// (up to FirstBurstLength). With InitialR2T=Yes, the target will
	// send R2T for additional data.
	if isWrite && s.params.immediateData {
		maxImmediate := s.params.firstBurstLength
		if maxImmediate > s.params.maxRecvDataSegmentLen {
			maxImmediate = s.params.maxRecvDataSegmentLen
		}
		if maxImmediate > len(writeData) {
			maxImmediate = len(writeData)
		}
		p.Data = writeData[:maxImmediate]
	}

	if err := s.send(p); err != nil {
		return nil, 0, fmt.Errorf("sending SCSI command: %w", err)
	}

	// Collect response
	var resultData []byte
	if expectLen > 0 {
		resultData = make([]byte, expectLen)
	}

	for {
		resp, err := s.recv()
		if err != nil {
			return nil, 0, fmt.Errorf("receiving response: %w", err)
		}

		switch resp.BHS.Opcode & 0x3f {
		case opSCSIResponse & 0x3f:
			// Update sequence numbers
			s.expStatSN = resp.BHS.statSN() + 1

			status := scsiStatus(resp.BHS.OpSpecific1[0])

			// Check for data in the response PDU itself (status with data)
			if len(resp.Data) > 0 && expectLen > 0 {
				copy(resultData, resp.Data)
			}

			if status != scsiStatusGood {
				return resultData, status, fmt.Errorf("SCSI command failed: %s", status)
			}
			return resultData, status, nil

		case opSCSIDataIn & 0x3f:
			// Data-In PDU — copy data at the specified buffer offset
			offset := resp.BHS.bufferOffset()
			if len(resp.Data) > 0 && int(offset)+len(resp.Data) <= len(resultData) {
				copy(resultData[offset:], resp.Data)
			}
			// Update StatSN if S bit is set (status included)
			if resp.BHS.OpSpecific1[0]&0x01 != 0 {
				s.expStatSN = resp.BHS.statSN() + 1
				status := scsiStatus(resp.BHS.OpSpecific1[0] >> 1 & 0x7f)
				// For DataIn with S bit, check status byte from flags
				// Actually the status is in byte 3 of BHS which isn't in OpSpecific1.
				// Let's parse it from the right place.
				// In Data-In PDU: byte 36 (OpSpecific2[16]) has status when S=1
				// Correction: For Data-In with S bit, the status is in the Opcode-specific
				// field. Per RFC 7143 §11.7: Status is at BHS byte 3.
				// BHS byte 3 is OpSpecific1[2].
				status = scsiStatus(resp.BHS.OpSpecific1[2])
				if status != scsiStatusGood {
					return resultData, status, fmt.Errorf("SCSI data-in status: %s", status)
				}
				return resultData, status, nil
			}

		case opR2T & 0x3f:
			// Ready to Transfer — target requests write data
			r2tTag := resp.BHS.r2tTargetXferTag()
			r2tOffset := resp.BHS.r2tBufferOffset()
			r2tLen := resp.BHS.r2tDesiredLength()
			s.expStatSN = resp.BHS.statSN() + 1

			if err := s.sendDataOut(tag, r2tTag, writeData, r2tOffset, r2tLen); err != nil {
				return nil, 0, fmt.Errorf("sending data-out for R2T: %w", err)
			}

		case opNOPIn & 0x3f:
			// NOP-In — respond with NOP-Out if target requests it
			if resp.BHS.InitTaskTag != 0xffffffff {
				s.sendNOPOut(resp.BHS.InitTaskTag)
			}

		case opReject & 0x3f:
			return nil, 0, fmt.Errorf("iSCSI command rejected by target")

		default:
			return nil, 0, fmt.Errorf("unexpected opcode 0x%02x during SCSI command", resp.BHS.Opcode)
		}
	}
}

// sendDataOut sends Data-Out PDUs in response to an R2T.
func (s *session) sendDataOut(taskTag, xferTag uint32, data []byte, offset, length uint32) error {
	maxSegment := s.params.maxRecvDataSegmentLen
	var dataSN uint32
	sent := uint32(0)

	for sent < length {
		chunkSize := int(length - sent)
		if chunkSize > maxSegment {
			chunkSize = maxSegment
		}

		dataOffset := offset + sent
		if int(dataOffset)+chunkSize > len(data) {
			chunkSize = len(data) - int(dataOffset)
			if chunkSize <= 0 {
				break
			}
		}

		p := &pdu{}
		p.BHS.Opcode = opSCSIDataOut
		if sent+uint32(chunkSize) >= length {
			p.BHS.Opcode |= bhsFlagFinal // final data-out for this R2T
		}
		p.BHS.InitTaskTag = taskTag
		p.BHS.LUN = s.encodeLUN()
		p.BHS.setTargetXferTag(xferTag)
		p.BHS.setExpStatSN(s.expStatSN)
		p.BHS.setDataSN(dataSN)
		p.BHS.setBufferOffset(dataOffset)
		p.Data = data[dataOffset : dataOffset+uint32(chunkSize)]

		if err := s.send(p); err != nil {
			return fmt.Errorf("sending data-out PDU (DataSN=%d): %w", dataSN, err)
		}

		dataSN++
		sent += uint32(chunkSize)
	}
	return nil
}

// sendNOPOut sends a NOP-Out response (for target-initiated NOP-In pings).
func (s *session) sendNOPOut(targetTaskTag uint32) error {
	p := &pdu{}
	p.BHS.Opcode = opNOPOut | bhsFlagFinal
	p.BHS.InitTaskTag = 0xffffffff // no task for solicited NOP-Out
	p.BHS.LUN = s.encodeLUN()
	p.BHS.setTargetXferTag(targetTaskTag)
	p.BHS.setCmdSN(s.cmdSN)
	p.BHS.setExpStatSN(s.expStatSN)
	return s.send(p)
}

// logout sends an iSCSI logout request and waits for the response.
func (s *session) logout() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	p := &pdu{}
	p.BHS.Opcode = opLogoutReq | bhsFlagFinal
	p.BHS.OpSpecific1[0] = 0x00 // reason: close session
	p.BHS.InitTaskTag = s.nextTaskTag()
	p.BHS.setCmdSN(s.cmdSN)
	p.BHS.setExpStatSN(s.expStatSN)
	s.cmdSN++

	if err := s.send(p); err != nil {
		return fmt.Errorf("sending logout: %w", err)
	}

	resp, err := s.recv()
	if err != nil {
		// Don't fail hard on logout recv errors — the connection may already be closing
		return nil
	}

	if resp.BHS.Opcode&0x3f != opLogoutResp&0x3f {
		return fmt.Errorf("expected logout response, got opcode 0x%02x", resp.BHS.Opcode)
	}

	return nil
}

// close performs logout and closes the TCP connection.
func (s *session) close() error {
	_ = s.logout()
	return s.conn.Close()
}

// readCapacity issues a READ CAPACITY command to determine block size and count.
func (s *session) readCapacity() (blockSize uint32, blockCount uint64, err error) {
	// Try READ CAPACITY(10) first
	cdb := scsiReadCapacity10()
	data, status, err := s.scsiCommand(cdb, nil, 8)
	if err != nil {
		return 0, 0, fmt.Errorf("READ CAPACITY(10): %w", err)
	}
	if status != scsiStatusGood {
		return 0, 0, fmt.Errorf("READ CAPACITY(10) status: %s", status)
	}

	lastLBA10, bs := parseReadCapacity10(data)
	if lastLBA10 == 0xffffffff {
		// LUN is larger than 2TB, use READ CAPACITY(16)
		cdb16 := scsiReadCapacity16()
		data16, status16, err := s.scsiCommand(cdb16, nil, 32)
		if err != nil {
			return 0, 0, fmt.Errorf("READ CAPACITY(16): %w", err)
		}
		if status16 != scsiStatusGood {
			return 0, 0, fmt.Errorf("READ CAPACITY(16) status: %s", status16)
		}
		lastLBA64, bs64 := parseReadCapacity16(data16)
		return bs64, lastLBA64 + 1, nil
	}

	return bs, uint64(lastLBA10) + 1, nil
}

// readBlocks reads blocks from the target at the given LBA.
func (s *session) readBlocks(lba uint64, count uint32, blockSize uint32) ([]byte, error) {
	xferLen := uint32(count) * blockSize

	var cdb []byte
	if lba > 0xffffffff || count > 0xffff {
		cdb = scsiRead16(lba, count)
	} else {
		cdb = scsiRead10(uint32(lba), uint16(count))
	}

	data, status, err := s.scsiCommand(cdb, nil, xferLen)
	if err != nil {
		return nil, err
	}
	if status != scsiStatusGood {
		return nil, fmt.Errorf("READ status: %s", status)
	}
	return data, nil
}

// writeBlocks writes blocks to the target at the given LBA.
func (s *session) writeBlocks(lba uint64, data []byte, blockSize uint32) error {
	count := uint32(len(data)) / blockSize

	var cdb []byte
	if lba > 0xffffffff || count > 0xffff {
		cdb = scsiWrite16(lba, count)
	} else {
		cdb = scsiWrite10(uint32(lba), uint16(count))
	}

	_, status, err := s.scsiCommand(cdb, data, 0)
	if err != nil {
		return err
	}
	if status != scsiStatusGood {
		return fmt.Errorf("WRITE status: %s", status)
	}
	return nil
}

// generateISID creates a random ISID for session identification.
func generateISID() [6]byte {
	var isid [6]byte
	isid[0] = 0x40 // Type = random
	b := make([]byte, 5)
	rand.Read(b)
	copy(isid[1:], b)
	return isid
}

// lunToBytes encodes a single-level LUN number to the 8-byte SAM representation.
func lunToBytes(lun int) [8]byte {
	var b [8]byte
	binary.BigEndian.PutUint16(b[0:2], uint16(lun))
	return b
}
