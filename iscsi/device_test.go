package iscsi

import (
	"io"
	"testing"
)

func TestDeviceSeek(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 2048,
		capacity:   2048 * 512,
	}

	// SeekStart
	pos, err := d.Seek(1024, io.SeekStart)
	if err != nil {
		t.Fatalf("SeekStart: %v", err)
	}
	if pos != 1024 {
		t.Errorf("SeekStart: expected 1024, got %d", pos)
	}

	// SeekCurrent
	pos, err = d.Seek(512, io.SeekCurrent)
	if err != nil {
		t.Fatalf("SeekCurrent: %v", err)
	}
	if pos != 1536 {
		t.Errorf("SeekCurrent: expected 1536, got %d", pos)
	}

	// SeekEnd
	pos, err = d.Seek(-512, io.SeekEnd)
	if err != nil {
		t.Fatalf("SeekEnd: %v", err)
	}
	expected := d.capacity - 512
	if pos != expected {
		t.Errorf("SeekEnd: expected %d, got %d", expected, pos)
	}

	// SeekStart to 0
	pos, err = d.Seek(0, io.SeekStart)
	if err != nil {
		t.Fatalf("SeekStart(0): %v", err)
	}
	if pos != 0 {
		t.Errorf("SeekStart(0): expected 0, got %d", pos)
	}

	// SeekEnd to get total size
	pos, err = d.Seek(0, io.SeekEnd)
	if err != nil {
		t.Fatalf("SeekEnd(0): %v", err)
	}
	if pos != d.capacity {
		t.Errorf("SeekEnd(0): expected %d, got %d", d.capacity, pos)
	}
}

func TestDeviceSeekErrors(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 100,
		capacity:   100 * 512,
	}

	// Negative position
	_, err := d.Seek(-1, io.SeekStart)
	if err == nil {
		t.Error("expected error for negative seek position")
	}

	// Invalid whence
	_, err = d.Seek(0, 99)
	if err == nil {
		t.Error("expected error for invalid whence")
	}
}

func TestDeviceCapacity(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 2048,
		capacity:   2048 * 512,
	}

	if d.Capacity() != 2048*512 {
		t.Errorf("Capacity: expected %d, got %d", 2048*512, d.Capacity())
	}
	if d.BlockSize() != 512 {
		t.Errorf("BlockSize: expected 512, got %d", d.BlockSize())
	}
	if d.BlockCount() != 2048 {
		t.Errorf("BlockCount: expected 2048, got %d", d.BlockCount())
	}
}

func TestDeviceReadAtNegativeOffset(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 100,
		capacity:   100 * 512,
	}

	_, err := d.ReadAt(make([]byte, 10), -1)
	if err == nil {
		t.Error("expected error for negative offset")
	}
}

func TestDeviceReadAtBeyondCapacity(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 100,
		capacity:   100 * 512,
	}

	_, err := d.ReadAt(make([]byte, 10), d.capacity)
	if err != io.EOF {
		t.Errorf("expected io.EOF, got %v", err)
	}
}

func TestDeviceWriteAtNegativeOffset(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 100,
		capacity:   100 * 512,
	}

	_, err := d.WriteAt(make([]byte, 10), -1)
	if err == nil {
		t.Error("expected error for negative offset")
	}
}

func TestDeviceWriteAtEmpty(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 100,
		capacity:   100 * 512,
	}

	n, err := d.WriteAt([]byte{}, 0)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 bytes written, got %d", n)
	}
}

func TestDeviceReadAtEmpty(t *testing.T) {
	d := &Device{
		blockSize:  512,
		blockCount: 100,
		capacity:   100 * 512,
	}

	n, err := d.ReadAt([]byte{}, 0)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 bytes read, got %d", n)
	}
}
