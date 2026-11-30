package conformance

import (
	"context"
	"testing"

	"enkv.sh/sdk/output"
	protocol "enkv.sh/sdk/protocols/output"
)

type continuityAuthor struct {
	*synthetic
	mutate, wrong bool
}

func (p *continuityAuthor) QualifyResourceContinuity(_ context.Context, r protocol.ResourceContinuityRequest) (output.ResourceContinuity, error) {
	if p.mutate {
		r.Original.TargetData[0] = 'X'
	}
	key := []byte("physical/key")
	if p.wrong {
		key = []byte("another/key")
	}
	return output.ResourceContinuity{OriginalResourceKey: key, CurrentResourceKey: []byte("physical/key")}, nil
}

// full_only: false
func TestResourceContinuityAuthorChecksDetectWrongKeysAndMutation(t *testing.T) {
	for _, condition := range []string{"valid", "wrong-key", "mutation"} {
		t.Run(condition, func(t *testing.T) {
			base, err := newImplementation()
			if err != nil {
				t.Fatal(err)
			}
			p := &continuityAuthor{synthetic: base, wrong: condition == "wrong-key", mutate: condition == "mutation"}
			r := protocol.ResourceRecord{TargetContractID: "old/v1", CanonicalTarget: "physical/key", TargetData: []byte("original"), PayloadEncoding: protocol.EncodingRaw}
			current := r
			current.TargetContractID = "new/v2"
			request := protocol.ResourceContinuityRequest{Schema: 1, DeadlineUnixMillis: 4102444800000, DomainID: repeatedID(1), DescriptorID: p.Identity().DescriptorID, CoordinateID: repeatedID(2), BindingIncarnationID: repeatedID(3), EntryIncarnationID: repeatedID(4), OriginalAttemptID: repeatedID(5), OriginalRowDigest: repeatedID(6), DeletionDigest: repeatedID(7), ServiceContractID: "service", Original: r, Current: current}
			err = CheckResourceContinuityImplementation(t.Context(), output.RunPublic, p, ContinuityFixture{Request: request, Accepted: true, OriginalResourceKey: []byte("physical/key"), CurrentResourceKey: []byte("physical/key")})
			if (err == nil) != (condition == "valid") {
				t.Fatal("author defect was not detected", condition, err)
			}
			if p.calls != 0 {
				t.Fatal("passive check entered effect callback")
			}
		})
	}
}
