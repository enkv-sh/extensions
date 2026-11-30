package output

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// full_only: false
func TestPublicParametersAndSharedTargetLimit(t *testing.T) {
	for _, body := range []string{`{}`, `[]`, `"x"`, ` {"x":1}`, `{"x":1 }`, `{"x":1,"\u0078":2}`, `{"x":"\ud800"}`} {
		if ValidPublicParameters([]byte(body)) {
			t.Fatalf("invalid public parameters accepted: %q", body)
		}
	}
	if !ValidPublicParameters(nil) || !ValidPublicParameters([]byte(`{"n":1.00,"x":"雪"}`)) {
		t.Fatal("valid exact public facts refused")
	}
	target := testTarget()
	target.WriteSettings = []byte(`{"value_type":"string"}`)
	target.ConsumerParameters = []byte(`{"region":"us-east-1"}`)
	target.WriteSemanticsID = "original/v1"
	target.TargetData = bytes.Repeat([]byte{1}, 4096-53-15)
	if !target.Valid() {
		t.Fatal("exact shared limit refused")
	}
	target.TargetData = append(target.TargetData, 1)
	if target.Valid() {
		t.Fatal("first shared excess accepted")
	}
	target = testTarget()
	target.WriteSettings = []byte(`{"x":"` + strings.Repeat("x", 2040) + `"}`)
	if !target.Valid() {
		t.Fatal("2048-byte object refused")
	}
	target.WriteSettings = []byte(`{"x":"` + strings.Repeat("x", 2041) + `"}`)
	if target.Valid() {
		t.Fatal("2049-byte object accepted")
	}
}

// full_only: false
func TestTargetOptionalSectionsIndependentTail(t *testing.T) {
	target := testTarget()
	target.WriteSettings = []byte(`{"value_type":"string"}`)
	target.ConsumerParameters = []byte(`{"region":"us-east-1"}`)
	target.WriteSemanticsID = "private-output/v1"
	body, err := EncodeTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	tail, err := hex.DecodeString("07000000177b2276616c75655f74797065223a22737472696e67227d000000167b22726567696f6e223a2275732d656173742d31227d00000011707269766174652d6f75747075742f7631")
	if err != nil || !bytes.Contains(body, tail) {
		t.Fatal("independent mask/blob tail differs")
	}
	decoded, err := DecodeTarget(body)
	if err != nil || !bytes.Equal(decoded.WriteSettings, target.WriteSettings) || !bytes.Equal(decoded.ConsumerParameters, target.ConsumerParameters) || decoded.WriteSemanticsID != target.WriteSemanticsID {
		t.Fatal("public facts changed", err)
	}
	bad := bytes.Clone(body)
	at := bytes.Index(bad, tail)
	bad[at] |= 8
	if _, err := DecodeTarget(bad); err == nil {
		t.Fatal("unknown option bit accepted")
	}
	target.WriteSemanticsID = target.TargetContractID
	if target.Valid() {
		t.Fatal("explicit default namespace accepted")
	}
}
