package iscsi_test

import (
	"fmt"

	"github.com/diskfs/go-diskfs/iscsi"
	"github.com/diskfs/go-diskfs/util"
)

// Compile-time check that *Device implements util.File.
var _ util.File = (*iscsi.Device)(nil)

// ExampleDial demonstrates connecting to an iSCSI target and using
// the Device with go-diskfs filesystem operations.
//
// This example shows the API but cannot be run without a real target.
func ExampleDial() {
	// Connect to an iSCSI target
	dev, err := iscsi.Dial(
		"192.168.1.100:3260",
		"iqn.2024-01.com.example:storage",
		nil, // default options
	)
	if err != nil {
		fmt.Printf("connect error: %v\n", err)
		return
	}
	defer dev.Close()

	fmt.Printf("Connected: %d bytes (%d blocks of %d bytes)\n",
		dev.Capacity(), dev.BlockCount(), dev.BlockSize())

	// The dev can now be passed to fat32.Create(dev, dev.Capacity(), 0, 512, "LABEL")
	// or any other go-diskfs filesystem that accepts a util.File.
}
