package conformance

import (
	"bytes"
	"context"

	"enkv.sh/sdk/output"
	protocol "enkv.sh/sdk/protocols/output"
)

// ContinuityFixture supplies independently expected keys for a passive resource
// comparison. It grants no ownership, service qualification or effect authority.
type ContinuityFixture struct {
	Request                                 protocol.ResourceContinuityRequest
	Accepted                                bool
	OriginalResourceKey, CurrentResourceKey []byte
}

// CheckResourceContinuityImplementation checks raw callback results, unchanged
// inputs and the serving exchange. Expected keys must come from the resource's
// independent consumer, not from the callback under test.
func CheckResourceContinuityImplementation(ctx context.Context, serve ServePublic, impl output.Implementation, f ContinuityFixture) error {
	if ctx == nil || serve == nil || nilImplementation(impl) {
		return failure("continuity: missing context or implementation")
	}
	qualifier, ok := impl.(output.ResourceContinuityImplementation)
	if !ok {
		return failure("continuity: callback missing")
	}
	request, err := protocol.EncodeResourceContinuityRequest(f.Request)
	if err != nil || f.Request.DescriptorID != impl.Identity().DescriptorID {
		return failure("continuity: invalid request")
	}
	if err := callerContextError(ctx); err != nil {
		return err
	}
	result, callErr := qualifier.QualifyResourceContinuity(ctx, f.Request)
	after, err := protocol.EncodeResourceContinuityRequest(f.Request)
	if err != nil || !bytes.Equal(request, after) {
		return failure("continuity: callback changed borrowed facts")
	}
	if (callErr == nil) != (len(f.OriginalResourceKey) != 0 || len(f.CurrentResourceKey) != 0) || !bytes.Equal(result.OriginalResourceKey, f.OriginalResourceKey) || !bytes.Equal(result.CurrentResourceKey, f.CurrentResourceKey) {
		return failure("continuity: raw result differs from expectation")
	}
	id := repeatedID(29)
	hello, err := protocol.EncodeHello(protocol.Hello{ProtocolID: impl.Identity().ProtocolID, DescriptorID: impl.Identity().DescriptorID, ArtifactContractID: repeatedID(30)})
	if err != nil {
		return err
	}
	var control, response bytes.Buffer
	for _, frame := range []protocol.Frame{{Kind: protocol.KindHello, CorrelationID: id, Body: hello}, {Kind: protocol.KindResourceContinuityRequest, CorrelationID: id, Body: request}} {
		if err := protocol.WriteFrame(&control, frame); err != nil {
			return err
		}
	}
	if serve(ctx, output.PublicEndpoints{Control: &control, Result: &response}, impl) != 0 {
		return failure("continuity: serving failed")
	}
	ack, err := protocol.ReadExpectedFrame(&response, protocol.KindHelloAck, id, protocol.HelloBytes)
	if err != nil || !bytes.Equal(ack, hello) {
		return failure("continuity: hello differs")
	}
	body, err := protocol.ReadExpectedFrame(&response, protocol.KindResourceContinuityResult, id, protocol.MaximumResourceContinuityResultBytes)
	if err != nil {
		return failure("continuity: result framing differs")
	}
	decoded, err := protocol.DecodeResourceContinuityResult(body)
	if err != nil || protocol.RequireEOF(&response) != nil || protocol.ValidateResourceContinuityResponse(id, f.Request, decoded) != nil || decoded.Accepted != f.Accepted || f.Accepted && (!bytes.Equal(decoded.OriginalResourceKey, f.OriginalResourceKey) || !bytes.Equal(decoded.CurrentResourceKey, f.CurrentResourceKey)) {
		return failure("continuity: correlated result differs")
	}
	return callerContextError(ctx)
}
