# Plan: Pure-Userland iSCSI Library in Go

## Goal

Build a pure Go iSCSI initiator library that connects to a remote iSCSI target,
issues block-level SCSI commands over TCP (no kernel involvement), and exposes
the remote block device as a `util.File` interface so go-diskfs can format it
as FAT32 (or any other supported filesystem) directly.

## Architecture Overview

```
┌─────────────────────────────────────────────────┐
│  User Code / go-diskfs (FAT32, GPT, MBR, etc.)  │
│         operates on util.File interface          │
├─────────────────────────────────────────────────┤
│           iscsi.Device (util.File impl)          │
│     ReadAt/WriteAt/Seek → SCSI READ/WRITE       │
├─────────────────────────────────────────────────┤
│              iSCSI Session Layer                 │
│   Login, Logout, Task Management, R2T handling   │
├─────────────────────────────────────────────────┤
│            iSCSI Transport (TCP)                 │
│        PDU encode/decode, digest, framing        │
├─────────────────────────────────────────────────┤
│               Remote iSCSI Target                │
└─────────────────────────────────────────────────┘
```

## Package Layout

```
iscsi/
├── iscsi.go          # Public API: Dial, Device, Close
├── target.go         # Target/portal discovery types
├── session.go        # iSCSI session + connection state machine
├── pdu.go            # PDU (Protocol Data Unit) encode/decode
├── login.go          # Login phase negotiation (CHAP optional)
├── scsi.go           # SCSI CDB builders (READ10/16, WRITE10/16,
│                     #   READ CAPACITY, INQUIRY, TEST UNIT READY)
├── device.go         # Device type implementing util.File
├── errors.go         # Error types
└── iscsi_test.go     # Tests
```

## Implementation Steps

### Step 1: iSCSI PDU Layer (`pdu.go`)

Implement the iSCSI Basic Header Segment (BHS) — the 48-byte fixed header
present in every iSCSI PDU — plus data segment handling.

Key structures:
- `BHS` struct: opcode, flags, data-segment length, LUN, initiator task tag,
  and opcode-specific fields
- `PDU` struct: BHS + header digest + data segment + data digest
- Encode/Decode functions for reading/writing PDUs over a TCP connection
- Opcodes needed (initiator-side):
  - `LoginRequest` (0x03)
  - `LoginResponse` (0x23)
  - `SCSICommand` (0x01)
  - `SCSIResponse` (0x21)
  - `DataIn` (0x25)
  - `DataOut` (0x05)
  - `R2T` (0x31) — Ready to Transfer (target→initiator)
  - `NOPOut` (0x00) / `NOPIn` (0x20) — keepalive/ping
  - `LogoutRequest` (0x06) / `LogoutResponse` (0x26)
  - `TextRequest` (0x04) / `TextResponse` (0x24) — for discovery

Reference: RFC 7143 (iSCSI) §11 for PDU formats.

### Step 2: Login Phase (`login.go`)

Implement the iSCSI login negotiation:

1. **Security Negotiation** (optional): CHAP authentication
2. **Operational Negotiation**: Agree on parameters like:
   - `MaxRecvDataSegmentLength`
   - `FirstBurstLength` / `MaxBurstLength`
   - `InitialR2T` (yes/no)
   - `ImmediateData` (yes/no)
   - `MaxConnections`
   - `HeaderDigest` / `DataDigest` (None or CRC32C)
   - `DefaultTime2Wait` / `DefaultTime2Retain`

Key-value text negotiation uses `key=value\0` encoding in the data segment.

For MVP: support `AuthMethod=None` (no CHAP) and negotiate essential
operational parameters.

### Step 3: SCSI Command Builders (`scsi.go`)

Build SCSI CDB (Command Descriptor Block) byte sequences:

- **INQUIRY** (0x12, 6 bytes): Identify the device
- **TEST UNIT READY** (0x00, 6 bytes): Check device is online
- **READ CAPACITY(10)** (0x25, 10 bytes): Get block count and block size
- **READ CAPACITY(16)** (0x9E/0x10, 16 bytes): For large LUNs (>2TB)
- **READ(10)** (0x28, 10 bytes): Read blocks (up to 2TB addressing)
- **READ(16)** (0x88, 16 bytes): Read blocks (large LUN support)
- **WRITE(10)** (0x2A, 10 bytes): Write blocks
- **WRITE(16)** (0x8A, 16 bytes): Write blocks (large LUN support)

Each builder takes logical parameters (LBA, transfer length) and returns
`[]byte` CDB.

### Step 4: Session Management (`session.go`)

Implement the iSCSI session state machine:

- `Session` struct holds: TCP connection, negotiated parameters,
  command sequence numbers (CmdSN/ExpCmdSN/MaxCmdSN), initiator task tag counter
- `newSession()`: Establish TCP connection, run login phase
- `executeCommand()`: Send SCSI command PDU, handle DataIn/R2T/DataOut flow,
  return SCSI response + data
- Sequence number management (CmdSN windowing)
- R2T handling for writes: target requests data in chunks, initiator responds
  with DataOut PDUs
- NOP-In/NOP-Out for keepalives (background goroutine)
- `close()`: Send logout request, close TCP connection

### Step 5: Device — `util.File` Implementation (`device.go`)

```go
type Device struct {
    session    *session
    blockSize  uint32
    blockCount uint64
    pos        int64  // current seek position
}
```

Methods:
- `ReadAt(p []byte, off int64) (int, error)`:
  Convert byte offset → LBA + block count, issue READ(10/16),
  handle partial-block alignment at start/end
- `WriteAt(p []byte, off int64) (int, error)`:
  Same conversion, issue WRITE(10/16), handle alignment
- `Seek(offset int64, whence int) (int64, error)`:
  Standard seek implementation using `pos`, `blockSize * blockCount` as size

This type satisfies `util.File` (which requires `io.ReaderAt + io.WriterAt + io.Seeker`).

### Step 6: Public API (`iscsi.go`)

```go
// Dial connects to an iSCSI target and returns a Device.
func Dial(target string, lun int) (*Device, error)

// Device methods: ReadAt, WriteAt, Seek, Close
// Device also exposes: BlockSize(), Capacity()
```

`target` format: `iscsi://<host>:<port>/<target-name>` or just `<host>:<port>`
with target name passed separately.

### Step 7: Integration with go-diskfs

Show how to use the iSCSI Device with go-diskfs to format FAT32:

```go
dev, _ := iscsi.Dial("iscsi://192.168.1.100:3260/iqn.2024-01.com.example:storage", 0)
defer dev.Close()

// dev implements util.File, so pass it directly to FAT32:
fs, _ := fat32.Create(dev, dev.Capacity(), 0, 512, "MY_VOLUME")
// Now use fs to create files, directories, etc.
```

The existing go-diskfs `disk.Disk` struct currently wraps `*os.File` directly,
so we have two options:
1. **Direct filesystem use**: Call `fat32.Create(dev, ...)` directly (works today)
2. **Extend diskfs.go**: Add an `OpenDevice(util.File, size)` function that
   creates a `Disk` from any `util.File` (small change, more ergonomic)

Option 1 works without any changes to existing code. Option 2 is a small
enhancement for better ergonomics.

### Step 8: Tests

- Unit tests for PDU encode/decode (round-trip serialization)
- Unit tests for CDB builders
- Unit tests for login text parameter negotiation parsing
- Integration test using a containerized iSCSI target (e.g., `targetcli` in Docker)
  that creates a small disk, formats it as FAT32 via go-diskfs, writes a file,
  reads it back, and verifies

## Key Design Decisions

1. **Single-connection sessions only (MVP)**: iSCSI supports multi-connection
   sessions (MC/S) but this adds significant complexity. Single connection is
   sufficient for correctness and reasonable performance.

2. **No discovery (MVP)**: Skip SendTargets discovery protocol initially.
   User provides target name and portal address directly.

3. **No CHAP auth (MVP)**: Support `AuthMethod=None` first. CHAP can be
   added later as it's a contained change in the login phase.

4. **READ(10)/WRITE(10) first**: Supports LUNs up to 2TB. Add READ(16)/WRITE(16)
   for larger LUNs as a follow-up.

5. **No header/data digests (MVP)**: Negotiate `HeaderDigest=None,DataDigest=None`.
   CRC32C support can be added later.

6. **Synchronous I/O**: Each ReadAt/WriteAt blocks until the SCSI command
   completes. This is simple and correct. Async/command queuing can be
   optimized later.

7. **Use go-diskfs for FAT32**: The existing `filesystem/fat32` package is
   mature and battle-tested. No need for a third-party library — it's already
   in this repo.

## Dependencies

- **Zero new dependencies** for the iSCSI protocol itself (pure Go, TCP only)
- go-diskfs's existing `util.File` interface for integration
- Standard library: `net`, `encoding/binary`, `sync`, `crypto/rand`

## Scope Summary

| Component | Effort | Notes |
|-----------|--------|-------|
| PDU encode/decode | Medium | Core building block, must be correct |
| Login negotiation | Medium | Text key-value parsing, state machine |
| SCSI CDB builders | Low | Simple byte packing |
| Session management | High | Sequence numbers, R2T flow, error handling |
| Device (util.File) | Medium | Block alignment, offset math |
| Public API | Low | Thin wrapper |
| Tests | Medium | Need iSCSI target for integration tests |
