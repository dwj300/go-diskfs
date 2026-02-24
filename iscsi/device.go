package iscsi

import (
	"fmt"
	"io"
	"sync"
)

// maxBlocksPerIO is the maximum number of blocks per single SCSI READ/WRITE.
// Kept conservative to stay within typical MaxBurstLength limits.
const maxBlocksPerIO = 128

// Device represents an iSCSI LUN exposed as a block device.
// It implements the util.File interface (io.ReaderAt + io.WriterAt + io.Seeker)
// so it can be used directly with go-diskfs filesystem implementations.
type Device struct {
	session    *session
	blockSize  uint32
	blockCount uint64
	capacity   int64 // total bytes

	pos int64 // current seek position
	mu  sync.Mutex
}

// BlockSize returns the logical block size in bytes.
func (d *Device) BlockSize() uint32 {
	return d.blockSize
}

// BlockCount returns the total number of blocks.
func (d *Device) BlockCount() uint64 {
	return d.blockCount
}

// Capacity returns the total device capacity in bytes.
func (d *Device) Capacity() int64 {
	return d.capacity
}

// ReadAt reads len(p) bytes from the device starting at byte offset off.
// It implements io.ReaderAt.
func (d *Device) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset: %d", off)
	}
	if off >= d.capacity {
		return 0, io.EOF
	}
	if off+int64(len(p)) > d.capacity {
		p = p[:d.capacity-off]
	}
	if len(p) == 0 {
		return 0, nil
	}

	bs := int64(d.blockSize)
	totalRead := 0

	// Handle misaligned start
	startLBA := off / bs
	startOffset := off % bs

	for totalRead < len(p) {
		remaining := len(p) - totalRead

		// Calculate how many blocks to read in this chunk
		// Account for potential start offset in the first block
		bytesNeeded := int64(remaining)
		if startOffset > 0 {
			bytesNeeded += startOffset
		}
		blocksNeeded := (bytesNeeded + bs - 1) / bs
		if blocksNeeded > int64(maxBlocksPerIO) {
			blocksNeeded = int64(maxBlocksPerIO)
		}

		lba := uint64(startLBA)
		data, err := d.session.readBlocks(lba, uint32(blocksNeeded), d.blockSize)
		if err != nil {
			if totalRead > 0 {
				return totalRead, err
			}
			return 0, fmt.Errorf("reading blocks at LBA %d: %v", lba, err)
		}

		// Copy from the read buffer, accounting for start offset
		src := data[startOffset:]
		n := copy(p[totalRead:], src)
		totalRead += n

		// Advance position
		startLBA += blocksNeeded
		startOffset = 0 // only the first chunk can have a start offset
	}

	return totalRead, nil
}

// WriteAt writes len(p) bytes to the device starting at byte offset off.
// It implements io.WriterAt.
func (d *Device) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset: %d", off)
	}
	if len(p) == 0 {
		return 0, nil
	}

	bs := int64(d.blockSize)
	totalWritten := 0

	startLBA := off / bs
	startOffset := off % bs

	for totalWritten < len(p) {
		remaining := len(p) - totalWritten

		// If we have a misaligned start or end, we need read-modify-write
		bytesNeeded := int64(remaining)
		if startOffset > 0 {
			bytesNeeded += startOffset
		}
		blocksNeeded := (bytesNeeded + bs - 1) / bs
		if blocksNeeded > int64(maxBlocksPerIO) {
			blocksNeeded = int64(maxBlocksPerIO)
		}

		lba := uint64(startLBA)
		writeSize := blocksNeeded * bs

		// Determine if we need read-modify-write
		needsRMW := startOffset > 0 || (int64(remaining)+startOffset < writeSize && totalWritten+int(writeSize-startOffset) > len(p))

		var buf []byte
		if needsRMW {
			// Read existing blocks
			var err error
			buf, err = d.session.readBlocks(lba, uint32(blocksNeeded), d.blockSize)
			if err != nil {
				return totalWritten, fmt.Errorf("read-modify-write read at LBA %d: %v", lba, err)
			}
		} else {
			buf = make([]byte, writeSize)
		}

		// Copy user data into the buffer
		n := copy(buf[startOffset:], p[totalWritten:])

		if err := d.session.writeBlocks(lba, buf, d.blockSize); err != nil {
			return totalWritten, fmt.Errorf("writing blocks at LBA %d: %v", lba, err)
		}

		totalWritten += n
		startLBA += blocksNeeded
		startOffset = 0
	}

	return totalWritten, nil
}

// Seek sets the offset for the next Read or Write to offset, interpreted
// according to whence: io.SeekStart, io.SeekCurrent, or io.SeekEnd.
// It implements io.Seeker.
func (d *Device) Seek(offset int64, whence int) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	var newPos int64
	switch whence {
	case io.SeekStart:
		newPos = offset
	case io.SeekCurrent:
		newPos = d.pos + offset
	case io.SeekEnd:
		newPos = d.capacity + offset
	default:
		return 0, fmt.Errorf("invalid whence: %d", whence)
	}

	if newPos < 0 {
		return 0, fmt.Errorf("negative seek position: %d", newPos)
	}
	d.pos = newPos
	return newPos, nil
}

// Close performs an iSCSI logout and closes the TCP connection.
func (d *Device) Close() error {
	return d.session.close()
}
