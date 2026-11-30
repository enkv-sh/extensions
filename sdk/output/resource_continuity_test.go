package output

import (
	"bytes"
	"context"
	"testing"

	protocol "enkv.sh/sdk/protocols/output"
)

type continuityImplementation struct {
	sampleImplementation
	calls             int
	different, refuse bool
}

func (p *continuityImplementation) QualifyResourceContinuity(ctx context.Context, r protocol.ResourceContinuityRequest) (ResourceContinuity, error) {
	p.calls++
	if _, ok := ctx.Deadline(); !ok {
		return ResourceContinuity{}, protocol.ErrProtocol
	}
	if p.refuse {
		return ResourceContinuity{}, protocol.ErrProtocol
	}
	current := []byte("same")
	if p.different {
		current = []byte("different")
	}
	return ResourceContinuity{OriginalResourceKey: []byte("same"), CurrentResourceKey: current}, nil
}

// full_only: false
func TestServePublicResourceContinuityIsPassiveAndCorrelated(t *testing.T) {
	for _, condition := range []string{"equal", "different", "refused", "unsupported"} {
		t.Run(condition, func(t *testing.T) {
			p := &continuityImplementation{different: condition == "different", refuse: condition == "refused"}
			var impl Implementation = p
			if condition == "unsupported" {
				impl = &p.sampleImplementation
			}
			r := protocol.ResourceRecord{TargetContractID: "t", CanonicalTarget: "a/key", TargetData: []byte(`{"key":"one"}`), PayloadEncoding: protocol.EncodingRaw}
			request := protocol.ResourceContinuityRequest{Schema: 1, DeadlineUnixMillis: 4102444800000, DomainID: testID(1), DescriptorID: impl.Identity().DescriptorID, CoordinateID: testID(2), BindingIncarnationID: testID(3), EntryIncarnationID: testID(4), OriginalAttemptID: testID(5), OriginalRowDigest: testID(6), DeletionDigest: testID(7), ServiceContractID: "s", Original: r, Current: r}
			body, err := protocol.EncodeResourceContinuityRequest(request)
			if err != nil {
				t.Fatal(err)
			}
			id := testID(8)
			hello, err := protocol.EncodeHello(protocol.Hello{ProtocolID: protocol.ProtocolID(), DescriptorID: impl.Identity().DescriptorID, ArtifactContractID: testID(10)})
			if err != nil {
				t.Fatal(err)
			}
			var control, response bytes.Buffer
			for _, frame := range []protocol.Frame{{Kind: protocol.KindHello, CorrelationID: id, Body: hello}, {Kind: protocol.KindResourceContinuityRequest, CorrelationID: id, Body: body}} {
				if err := protocol.WriteFrame(&control, frame); err != nil {
					t.Fatal(err)
				}
			}
			if err := ServePublic(t.Context(), PublicEndpoints{Control: &control, Result: &response}, impl); err != nil {
				t.Fatal(err)
			}
			if _, err := protocol.ReadExpectedFrame(&response, protocol.KindHelloAck, id, protocol.HelloBytes); err != nil {
				t.Fatal(err)
			}
			resultBody, err := protocol.ReadExpectedFrame(&response, protocol.KindResourceContinuityResult, id, protocol.MaximumResourceContinuityResultBytes)
			if err != nil {
				t.Fatal(err)
			}
			result, err := protocol.DecodeResourceContinuityResult(resultBody)
			if err != nil || protocol.ValidateResourceContinuityResponse(id, request, result) != nil || result.Accepted != (condition == "equal") || protocol.RequireEOF(&response) != nil {
				t.Fatal("unexpected correlated result", result, err)
			}
			if p.prepares != 0 || p.sends != 0 || p.closes != 0 || p.publicCalls != 0 {
				t.Fatal("resource check entered another callback")
			}
		})
	}
}
