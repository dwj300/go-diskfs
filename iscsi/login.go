package iscsi

import (
	"fmt"
	"strconv"
	"strings"
)

// loginParams holds the negotiated iSCSI operational parameters.
type loginParams struct {
	targetName            string
	maxRecvDataSegmentLen int
	maxBurstLength        int
	firstBurstLength      int
	initialR2T            bool
	immediateData         bool
}

// defaultLoginParams returns conservative defaults.
func defaultLoginParams() loginParams {
	return loginParams{
		maxRecvDataSegmentLen: 65536,
		maxBurstLength:        262144,
		firstBurstLength:      65536,
		initialR2T:            true,
		immediateData:         true,
	}
}

// encodeTextParams encodes key=value pairs into an iSCSI text data segment.
// Each pair is separated by a null byte.
func encodeTextParams(params map[string]string) []byte {
	var parts []string
	for k, v := range params {
		parts = append(parts, k+"="+v)
	}
	result := strings.Join(parts, "\x00")
	return append([]byte(result), 0)
}

// decodeTextParams decodes an iSCSI text data segment into key=value pairs.
func decodeTextParams(data []byte) map[string]string {
	result := make(map[string]string)
	s := string(data)
	// Remove trailing null bytes
	s = strings.TrimRight(s, "\x00")
	if s == "" {
		return result
	}
	pairs := strings.Split(s, "\x00")
	for _, pair := range pairs {
		idx := strings.IndexByte(pair, '=')
		if idx < 0 {
			continue
		}
		key := pair[:idx]
		value := pair[idx+1:]
		result[key] = value
	}
	return result
}

// buildLoginRequestParams builds the key-value pairs for login operational negotiation.
func buildLoginRequestParams(initiatorName, targetName string) map[string]string {
	return map[string]string{
		"InitiatorName":           initiatorName,
		"TargetName":              targetName,
		"SessionType":             "Normal",
		"AuthMethod":              "None",
		"HeaderDigest":            "None",
		"DataDigest":              "None",
		"DefaultTime2Wait":        "2",
		"DefaultTime2Retain":      "0",
		"IFMarker":                "No",
		"OFMarker":                "No",
		"ErrorRecoveryLevel":      "0",
		"MaxConnections":          "1",
		"InitialR2T":              "Yes",
		"ImmediateData":           "Yes",
		"MaxBurstLength":          "262144",
		"FirstBurstLength":        "65536",
		"MaxOutstandingR2T":       "1",
		"MaxRecvDataSegmentLength": "65536",
		"DataPDUInOrder":          "Yes",
		"DataSequenceInOrder":     "Yes",
	}
}

// applyNegotiatedParams parses the target's login response and updates params.
func applyNegotiatedParams(params *loginParams, resp map[string]string) error {
	if v, ok := resp["TargetName"]; ok {
		params.targetName = v
	}
	if v, ok := resp["MaxRecvDataSegmentLength"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid MaxRecvDataSegmentLength %q: %v", v, err)
		}
		// Target's MaxRecvDataSegmentLength limits what we send to the target
		if n < params.maxRecvDataSegmentLen {
			params.maxRecvDataSegmentLen = n
		}
	}
	if v, ok := resp["MaxBurstLength"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid MaxBurstLength %q: %v", v, err)
		}
		if n < params.maxBurstLength {
			params.maxBurstLength = n
		}
	}
	if v, ok := resp["FirstBurstLength"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid FirstBurstLength %q: %v", v, err)
		}
		if n < params.firstBurstLength {
			params.firstBurstLength = n
		}
	}
	if v, ok := resp["InitialR2T"]; ok {
		params.initialR2T = strings.EqualFold(v, "Yes")
	}
	if v, ok := resp["ImmediateData"]; ok {
		params.immediateData = strings.EqualFold(v, "Yes")
	}
	return nil
}

// iSCSI login status class and detail codes.
const (
	loginStatusSuccess        uint16 = 0x0000
	loginStatusTargetMoved    uint16 = 0x0101
	loginStatusInitiatorError uint16 = 0x0200
	loginStatusTargetError    uint16 = 0x0300
)

// loginStatusString returns a human-readable description of the login status.
func loginStatusString(statusClass, statusDetail uint8) string {
	code := uint16(statusClass)<<8 | uint16(statusDetail)
	switch {
	case code == loginStatusSuccess:
		return "success"
	case statusClass == 1:
		return fmt.Sprintf("target moved (detail=%d)", statusDetail)
	case statusClass == 2:
		return fmt.Sprintf("initiator error (detail=%d)", statusDetail)
	case statusClass == 3:
		return fmt.Sprintf("target error (detail=%d)", statusDetail)
	default:
		return fmt.Sprintf("unknown status class=%d detail=%d", statusClass, statusDetail)
	}
}
