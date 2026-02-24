package iscsi

import (
	"testing"
)

func TestEncodeDecodeTextParams(t *testing.T) {
	params := map[string]string{
		"Key1": "Value1",
		"Key2": "Value2",
	}

	encoded := encodeTextParams(params)
	decoded := decodeTextParams(encoded)

	if len(decoded) != len(params) {
		t.Fatalf("expected %d params, got %d", len(params), len(decoded))
	}

	for k, v := range params {
		if decoded[k] != v {
			t.Errorf("param %q: expected %q, got %q", k, v, decoded[k])
		}
	}
}

func TestDecodeTextParamsEmpty(t *testing.T) {
	decoded := decodeTextParams([]byte{})
	if len(decoded) != 0 {
		t.Errorf("expected empty map, got %v", decoded)
	}

	decoded = decodeTextParams([]byte{0})
	if len(decoded) != 0 {
		t.Errorf("expected empty map for null byte, got %v", decoded)
	}
}

func TestDecodeTextParamsSingleValue(t *testing.T) {
	data := []byte("TargetName=iqn.test\x00")
	decoded := decodeTextParams(data)
	if decoded["TargetName"] != "iqn.test" {
		t.Errorf("expected iqn.test, got %q", decoded["TargetName"])
	}
}

func TestDecodeTextParamsMultiple(t *testing.T) {
	data := []byte("AuthMethod=None\x00HeaderDigest=None\x00DataDigest=None\x00")
	decoded := decodeTextParams(data)

	expected := map[string]string{
		"AuthMethod":   "None",
		"HeaderDigest": "None",
		"DataDigest":   "None",
	}

	for k, v := range expected {
		if decoded[k] != v {
			t.Errorf("%s: expected %q, got %q", k, v, decoded[k])
		}
	}
}

func TestDecodeTextParamsMalformed(t *testing.T) {
	// No equals sign — should be skipped
	data := []byte("BadEntry\x00GoodKey=GoodValue\x00")
	decoded := decodeTextParams(data)

	if _, ok := decoded["BadEntry"]; ok {
		t.Error("malformed entry should be skipped")
	}
	if decoded["GoodKey"] != "GoodValue" {
		t.Errorf("expected GoodValue, got %q", decoded["GoodKey"])
	}
}

func TestBuildLoginRequestParams(t *testing.T) {
	params := buildLoginRequestParams("iqn.initiator", "iqn.target")

	required := []string{
		"InitiatorName", "TargetName", "SessionType", "AuthMethod",
		"HeaderDigest", "DataDigest", "MaxBurstLength", "FirstBurstLength",
		"MaxRecvDataSegmentLength", "InitialR2T", "ImmediateData",
	}

	for _, key := range required {
		if _, ok := params[key]; !ok {
			t.Errorf("missing required parameter: %s", key)
		}
	}

	if params["InitiatorName"] != "iqn.initiator" {
		t.Errorf("InitiatorName: expected iqn.initiator, got %q", params["InitiatorName"])
	}
	if params["TargetName"] != "iqn.target" {
		t.Errorf("TargetName: expected iqn.target, got %q", params["TargetName"])
	}
	if params["AuthMethod"] != "None" {
		t.Errorf("AuthMethod: expected None, got %q", params["AuthMethod"])
	}
}

func TestApplyNegotiatedParams(t *testing.T) {
	params := defaultLoginParams()

	resp := map[string]string{
		"MaxRecvDataSegmentLength": "8192",
		"MaxBurstLength":           "131072",
		"FirstBurstLength":         "32768",
		"InitialR2T":               "Yes",
		"ImmediateData":            "No",
		"TargetName":               "iqn.target",
	}

	if err := applyNegotiatedParams(&params, resp); err != nil {
		t.Fatalf("applyNegotiatedParams: %v", err)
	}

	if params.maxRecvDataSegmentLen != 8192 {
		t.Errorf("maxRecvDataSegmentLen: expected 8192, got %d", params.maxRecvDataSegmentLen)
	}
	if params.maxBurstLength != 131072 {
		t.Errorf("maxBurstLength: expected 131072, got %d", params.maxBurstLength)
	}
	if params.firstBurstLength != 32768 {
		t.Errorf("firstBurstLength: expected 32768, got %d", params.firstBurstLength)
	}
	if !params.initialR2T {
		t.Error("initialR2T: expected true")
	}
	if params.immediateData {
		t.Error("immediateData: expected false")
	}
	if params.targetName != "iqn.target" {
		t.Errorf("targetName: expected iqn.target, got %q", params.targetName)
	}
}

func TestApplyNegotiatedParamsUsesMinimum(t *testing.T) {
	params := defaultLoginParams()
	params.maxRecvDataSegmentLen = 4096 // initiator has lower value

	resp := map[string]string{
		"MaxRecvDataSegmentLength": "65536", // target offers higher
	}

	if err := applyNegotiatedParams(&params, resp); err != nil {
		t.Fatalf("applyNegotiatedParams: %v", err)
	}

	// Should keep initiator's lower value
	if params.maxRecvDataSegmentLen != 4096 {
		t.Errorf("should keep minimum: expected 4096, got %d", params.maxRecvDataSegmentLen)
	}
}

func TestApplyNegotiatedParamsInvalid(t *testing.T) {
	params := defaultLoginParams()

	resp := map[string]string{
		"MaxRecvDataSegmentLength": "not_a_number",
	}

	if err := applyNegotiatedParams(&params, resp); err == nil {
		t.Error("expected error for invalid value")
	}
}

func TestLoginStatusString(t *testing.T) {
	tests := []struct {
		class  uint8
		detail uint8
		want   string
	}{
		{0, 0, "success"},
		{1, 1, "target moved (detail=1)"},
		{2, 0, "initiator error (detail=0)"},
		{3, 0, "target error (detail=0)"},
		{4, 0, "unknown status class=4 detail=0"},
	}

	for _, tt := range tests {
		got := loginStatusString(tt.class, tt.detail)
		if got != tt.want {
			t.Errorf("loginStatusString(%d, %d): expected %q, got %q", tt.class, tt.detail, tt.want, got)
		}
	}
}

func TestDefaultLoginParams(t *testing.T) {
	p := defaultLoginParams()

	if p.maxRecvDataSegmentLen != 65536 {
		t.Errorf("default maxRecvDataSegmentLen: expected 65536, got %d", p.maxRecvDataSegmentLen)
	}
	if p.maxBurstLength != 262144 {
		t.Errorf("default maxBurstLength: expected 262144, got %d", p.maxBurstLength)
	}
	if p.firstBurstLength != 65536 {
		t.Errorf("default firstBurstLength: expected 65536, got %d", p.firstBurstLength)
	}
	if !p.initialR2T {
		t.Error("default initialR2T: expected true")
	}
	if !p.immediateData {
		t.Error("default immediateData: expected true")
	}
}
