package output

import (
	"bytes"
	"reflect"
	"testing"
)

func continuityRequest() ResourceContinuityRequest {
	r := ResourceRecord{TargetContractID: "resource/v1", CanonicalTarget: "resource/account/key", ConsumerLocator: "", TargetData: []byte(`{"key":"one"}`), PayloadEncoding: EncodingRaw}
	return ResourceContinuityRequest{Schema: 1, DeadlineUnixMillis: 4102444800000, DomainID: testID(1), DescriptorID: testID(2), CoordinateID: testID(3), BindingIncarnationID: testID(4), EntryIncarnationID: testID(5), OriginalAttemptID: testID(6), OriginalRowDigest: testID(7), DeletionDigest: testID(8), ServiceContractID: "service/v1", Original: r, Current: r}
}

// full_only: false
func TestResourceContinuityBoundsAndExactCorrelation(t *testing.T) {
	r := continuityRequest()
	body, err := EncodeResourceContinuityRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeResourceContinuityRequest(body)
	if err != nil || !reflect.DeepEqual(decoded, r) {
		t.Fatal("continuity request changed", err)
	}
	for _, bad := range [][]byte{body[:len(body)-1], append(bytes.Clone(body), 0)} {
		if _, err := DecodeResourceContinuityRequest(bad); err == nil {
			t.Fatal("malformed request accepted")
		}
	}
	id := testID(9)
	digest, err := PublicRequestDigest(id, KindResourceContinuityRequest, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := ResourceContinuityResult{Schema: 1, RequestDigest: digest, Accepted: true, OriginalResourceKey: []byte("same"), CurrentResourceKey: []byte("same")}
	if ValidateResourceContinuityResponse(id, r, result) != nil {
		t.Fatal("exact comparison refused")
	}
	result.CurrentResourceKey = []byte("different")
	if ValidateResourceContinuityResponse(id, r, result) == nil {
		t.Fatal("different resource accepted")
	}
	result.CurrentResourceKey = []byte("same")
	r.Current.TargetContractID = "resource/v2"
	if ValidateResourceContinuityResponse(id, r, result) == nil {
		t.Fatal("other contract reused result")
	}
	r = continuityRequest()
	r.Current.TargetData = bytes.Repeat([]byte{1}, 4096)
	if _, err := EncodeResourceContinuityRequest(r); err != nil {
		t.Fatal("bounded public record refused", err)
	}
	r.Current.TargetData = append(r.Current.TargetData, 1)
	if _, err := EncodeResourceContinuityRequest(r); err == nil {
		t.Fatal("oversized record accepted")
	}
	result.CurrentResourceKey = bytes.Repeat([]byte{1}, 1025)
	if _, err := EncodeResourceContinuityResult(result); err == nil {
		t.Fatal("oversized key accepted")
	}
}
