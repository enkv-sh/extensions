package main

import (
	"testing"

	"enkv.sh/sdk/output"
	"enkv.sh/sdk/output/conformance"
	protocol "enkv.sh/sdk/protocols/output"
)

// full_only: false
func TestLocalResourceContinuityKeepsOriginalEndpointAndNamespace(t *testing.T) {
	implementation, err := newImplementation()
	if err != nil {
		t.Fatal(err)
	}
	command := authorCommand(t, implementation, "http://127.0.0.1:12345", "value", protocol.ActionWriteValue, []byte("value"), "v1")
	target := command.Target
	r := protocol.ResourceRecord{TargetContractID: target.TargetContractID, CanonicalTarget: target.CanonicalTarget, ConsumerLocator: target.ConsumerLocator, TargetData: target.TargetData, PayloadEncoding: target.PayloadEncoding}
	request := protocol.ResourceContinuityRequest{Schema: 1, DeadlineUnixMillis: 4102444800000, DomainID: command.DomainID, DescriptorID: implementation.Identity().DescriptorID, CoordinateID: command.CoordinateID, BindingIncarnationID: command.BindingIncarnationID, EntryIncarnationID: command.EntryIncarnationID, OriginalAttemptID: command.OwnedBirthAttemptID, OriginalRowDigest: command.BirthTargetRowDigest, DeletionDigest: protocol.ID{1}, ServiceContractID: target.ServiceContractID, Original: r, Current: r}
	if err := conformance.CheckResourceContinuityImplementation(t.Context(), output.RunPublic, implementation, conformance.ContinuityFixture{Request: request, Accepted: true, OriginalResourceKey: []byte(target.CanonicalTarget), CurrentResourceKey: []byte(target.CanonicalTarget)}); err != nil {
		t.Fatal(err)
	}
	request.Current.CanonicalTarget = "http://127.0.0.1:12345/values/other/value"
	if _, err := implementation.QualifyResourceContinuity(t.Context(), request); err == nil {
		t.Fatal("other namespace accepted")
	}
}
