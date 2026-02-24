package iscsi

import "fmt"

// DefaultPort is the standard iSCSI TCP port.
const DefaultPort = 3260

// DefaultInitiatorName is used when no initiator name is provided.
const DefaultInitiatorName = "iqn.2024-01.org.diskfs.go:initiator"

// Options configures the iSCSI connection.
type Options struct {
	// InitiatorName is the iSCSI Qualified Name (IQN) for the initiator.
	// If empty, DefaultInitiatorName is used.
	InitiatorName string

	// LUN is the Logical Unit Number to connect to (default 0).
	LUN int
}

// Dial connects to an iSCSI target at the given address and target name,
// performs login and capability discovery, and returns a Device that
// implements util.File (io.ReaderAt + io.WriterAt + io.Seeker).
//
// address should be "host:port" (e.g., "192.168.1.100:3260").
// targetName is the iSCSI target IQN (e.g., "iqn.2024-01.com.example:storage").
//
// The returned Device must be closed when no longer needed.
func Dial(address, targetName string, opts *Options) (*Device, error) {
	if opts == nil {
		opts = &Options{}
	}
	initiatorName := opts.InitiatorName
	if initiatorName == "" {
		initiatorName = DefaultInitiatorName
	}
	lun := uint8(opts.LUN)

	sess, err := newSession(address, initiatorName, targetName, lun)
	if err != nil {
		return nil, fmt.Errorf("iscsi: dial %s/%s: %v", address, targetName, err)
	}

	blockSize, blockCount, err := sess.readCapacity()
	if err != nil {
		sess.close()
		return nil, fmt.Errorf("iscsi: read capacity: %v", err)
	}

	if blockSize == 0 {
		sess.close()
		return nil, fmt.Errorf("iscsi: target reported zero block size")
	}

	return &Device{
		session:    sess,
		blockSize:  blockSize,
		blockCount: blockCount,
		capacity:   int64(blockCount) * int64(blockSize),
	}, nil
}
