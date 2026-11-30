package gcpsm

import (
	"bytes"
	"testing"

	"enkv.sh/sdk/output"
	"enkv.sh/sdk/output/conformance"
	protocol "enkv.sh/sdk/protocols/output"
)

// full_only: false
func TestResourceContinuityUsesExactRecordsWithoutEffects(t *testing.T) {
	implementation := testPublicImplementation(t)
	command, _ := testCommand(t, []byte("value"))
	target := command.Target
	old := protocol.ResourceRecord{TargetContractID: target.TargetContractID, CanonicalTarget: target.CanonicalTarget, ConsumerLocator: target.ConsumerLocator, TargetData: bytes.Clone(target.TargetData), PayloadEncoding: target.PayloadEncoding}
	current := old
	current.PayloadEncoding = protocol.EncodingBase64
	request := protocol.ResourceContinuityRequest{Schema: 1, DeadlineUnixMillis: 4102444800000, DomainID: command.DomainID, DescriptorID: implementation.Identity().DescriptorID, CoordinateID: command.CoordinateID, BindingIncarnationID: command.BindingIncarnationID, EntryIncarnationID: command.EntryIncarnationID, OriginalAttemptID: command.OwnedBirthAttemptID, OriginalRowDigest: command.BirthTargetRowDigest, DeletionDigest: protocol.ID{1}, ServiceContractID: target.ServiceContractID, Original: old, Current: current}
	if err := conformance.CheckResourceContinuityImplementation(t.Context(), output.RunPublic, implementation, conformance.ContinuityFixture{Request: request, Accepted: true, OriginalResourceKey: []byte(target.CanonicalTarget), CurrentResourceKey: []byte(target.CanonicalTarget)}); err != nil {
		t.Fatal(err)
	}
	for _, condition := range []string{"different-contract", "substituted-coordinate", "malformed-data", "different-service"} {
		t.Run(condition, func(t *testing.T) {
			bad := request
			switch condition {
			case "different-contract":
				bad.Current.TargetContractID = "unknown/v1"
			case "substituted-coordinate":
				bad.Current.CanonicalTarget += "-other"
			case "malformed-data":
				bad.Current.TargetData = []byte("{}")
			case "different-service":
				bad.ServiceContractID = "another/service"
			}
			result, err := implementation.QualifyResourceContinuity(t.Context(), bad)
			if err == nil || len(result.OriginalResourceKey) != 0 || len(result.CurrentResourceKey) != 0 {
				t.Fatal("unqualified resource accepted", condition, err)
			}
		})
	}
}
