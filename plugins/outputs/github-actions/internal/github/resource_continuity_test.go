package github

import (
	"testing"

	"enkv.sh/plugins/outputs/github-actions/profile"
	"enkv.sh/sdk/output"
	"enkv.sh/sdk/output/conformance"
	protocol "enkv.sh/sdk/protocols/output"
)

// full_only: false
func TestGitHubResourceContinuityKeepsScopeAndOriginalRecord(t *testing.T) {
	for _, scope := range []profile.Scope{profile.Repository, profile.Organization, profile.Environment} {
		implementation := testImplementation(scope)
		command := testCommand(t, scope, protocol.ActionWriteValue, testPolicy(scope), []byte("value"))
		target := command.Target
		r := protocol.ResourceRecord{TargetContractID: target.TargetContractID, CanonicalTarget: target.CanonicalTarget, ConsumerLocator: target.ConsumerLocator, TargetData: target.TargetData, PayloadEncoding: target.PayloadEncoding}
		request := protocol.ResourceContinuityRequest{Schema: 1, DeadlineUnixMillis: 4102444800000, DomainID: command.DomainID, DescriptorID: implementation.Identity().DescriptorID, CoordinateID: command.CoordinateID, BindingIncarnationID: command.BindingIncarnationID, EntryIncarnationID: command.EntryIncarnationID, OriginalAttemptID: command.OwnedBirthAttemptID, OriginalRowDigest: command.BirthTargetRowDigest, DeletionDigest: protocol.ID{1}, ServiceContractID: target.ServiceContractID, Original: r, Current: r}
		if err := conformance.CheckResourceContinuityImplementation(t.Context(), output.RunPublic, implementation, conformance.ContinuityFixture{Request: request, Accepted: true, OriginalResourceKey: []byte(target.CanonicalTarget), CurrentResourceKey: []byte(target.CanonicalTarget)}); err != nil {
			t.Fatal(scope, err)
		}
		request.Current.TargetData = []byte(`{"scope":0,"coordinate":"another"}`)
		if _, err := implementation.QualifyResourceContinuity(t.Context(), request); err == nil {
			t.Fatal("substituted resource record accepted", scope)
		}
	}
}
