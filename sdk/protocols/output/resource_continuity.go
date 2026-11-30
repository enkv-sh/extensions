package output

import (
	"bytes"
	"encoding/binary"
)

// ResourceRecord is one exact public resource interpretation. It grants no
// ownership; the host separately authenticates the original attempt and binding.
type ResourceRecord struct {
	TargetContractID, CanonicalTarget, ConsumerLocator string
	TargetData                                         []byte
	PayloadEncoding                                    uint8
}

func (v ResourceRecord) valid() bool {
	return validText(v.TargetContractID, MaximumIdentifierBytes) && validText(v.CanonicalTarget, MaximumCoordinateBytes) &&
		validOptionalText(v.ConsumerLocator, MaximumCoordinateBytes) && len(v.TargetData) <= MaximumTargetDataBytes &&
		(v.PayloadEncoding == EncodingRaw || v.PayloadEncoding == EncodingBase64)
}

// ResourceContinuityRequest binds passive interpretation to its exact admitted
// scope and both retained contracts. Byte fields borrow the encoded input.
type ResourceContinuityRequest struct {
	Schema                                                                         uint16
	DeadlineUnixMillis                                                             uint64
	DomainID, DescriptorID, CoordinateID, BindingIncarnationID, EntryIncarnationID ID
	OriginalAttemptID, OriginalRowDigest, DeletionDigest                           ID
	ServiceContractID                                                              string
	Original, Current                                                              ResourceRecord
}

// Valid checks the common public envelope, not the plugin's resource grammar.
func (v ResourceContinuityRequest) Valid() bool {
	return v.Schema == 1 && validDeadline(v.DeadlineUnixMillis) && !v.DomainID.IsZero() && !v.DescriptorID.IsZero() &&
		!v.CoordinateID.IsZero() && !v.BindingIncarnationID.IsZero() && !v.EntryIncarnationID.IsZero() &&
		!v.OriginalAttemptID.IsZero() && !v.OriginalRowDigest.IsZero() && !v.DeletionDigest.IsZero() &&
		validText(v.ServiceContractID, MaximumIdentifierBytes) && v.Original.valid() && v.Current.valid()
}

// EncodeResourceContinuityRequest returns the exact bounded public request.
func EncodeResourceContinuityRequest(v ResourceContinuityRequest) ([]byte, error) {
	if !v.Valid() {
		return nil, ErrProtocol
	}
	b := binary.BigEndian.AppendUint16(nil, v.Schema)
	b = binary.BigEndian.AppendUint64(b, v.DeadlineUnixMillis)
	for _, id := range []ID{v.DomainID, v.DescriptorID, v.CoordinateID, v.BindingIncarnationID, v.EntryIncarnationID, v.OriginalAttemptID, v.OriginalRowDigest, v.DeletionDigest} {
		b = append(b, id[:]...)
	}
	b = appendBlob(b, []byte(v.ServiceContractID))
	for _, r := range []ResourceRecord{v.Original, v.Current} {
		for _, s := range []string{r.TargetContractID, r.CanonicalTarget, r.ConsumerLocator} {
			b = appendBlob(b, []byte(s))
		}
		b = appendBlob(b, r.TargetData)
		b = append(b, r.PayloadEncoding)
	}
	if len(b) > MaximumResourceContinuityRequestBytes {
		return nil, ErrCapacity
	}
	return b, nil
}

// DecodeResourceContinuityRequest borrows public target data from b.
func DecodeResourceContinuityRequest(b []byte) (ResourceContinuityRequest, error) {
	if len(b) > MaximumResourceContinuityRequestBytes {
		return ResourceContinuityRequest{}, ErrCapacity
	}
	r := reader{b: b}
	v := ResourceContinuityRequest{Schema: r.u16(), DeadlineUnixMillis: r.u64()}
	for _, id := range []*ID{&v.DomainID, &v.DescriptorID, &v.CoordinateID, &v.BindingIncarnationID, &v.EntryIncarnationID, &v.OriginalAttemptID, &v.OriginalRowDigest, &v.DeletionDigest} {
		*id = r.id()
	}
	v.ServiceContractID = string(r.blob(MaximumIdentifierBytes))
	for _, record := range []*ResourceRecord{&v.Original, &v.Current} {
		record.TargetContractID = string(r.blob(MaximumIdentifierBytes))
		record.CanonicalTarget = string(r.blob(MaximumCoordinateBytes))
		record.ConsumerLocator = string(r.blob(MaximumCoordinateBytes))
		record.TargetData = r.blob(MaximumTargetDataBytes)
		record.PayloadEncoding = r.u8()
	}
	if r.end() != nil || !v.Valid() {
		return ResourceContinuityRequest{}, ErrProtocol
	}
	return v, nil
}

// ResourceContinuityResult reports independently interpreted public resource
// keys. An accepted result does not itself establish ownership or effect authority.
type ResourceContinuityResult struct {
	Schema                                  uint16
	RequestDigest                           ID
	Accepted                                bool
	OriginalResourceKey, CurrentResourceKey []byte
}

// EncodeResourceContinuityResult returns an accepted pair or canonical refusal.
func EncodeResourceContinuityResult(v ResourceContinuityResult) ([]byte, error) {
	if v.Schema != 1 || v.RequestDigest.IsZero() || v.Accepted && (len(v.OriginalResourceKey) == 0 || len(v.CurrentResourceKey) == 0 || len(v.OriginalResourceKey) > MaximumCoordinateBytes || len(v.CurrentResourceKey) > MaximumCoordinateBytes) || !v.Accepted && (len(v.OriginalResourceKey) != 0 || len(v.CurrentResourceKey) != 0) {
		return nil, ErrProtocol
	}
	b := resultHeader(v.Schema, v.RequestDigest, v.Accepted)
	if v.Accepted {
		b = appendBlob(b, v.OriginalResourceKey)
		b = appendBlob(b, v.CurrentResourceKey)
	}
	return b, nil
}

// DecodeResourceContinuityResult borrows public keys from b.
func DecodeResourceContinuityResult(b []byte) (ResourceContinuityResult, error) {
	if len(b) > MaximumResourceContinuityResultBytes {
		return ResourceContinuityResult{}, ErrCapacity
	}
	r := reader{b: b}
	s, d, a := readResultHeader(&r)
	v := ResourceContinuityResult{Schema: s, RequestDigest: d, Accepted: a}
	if a {
		v.OriginalResourceKey = r.blob(MaximumCoordinateBytes)
		v.CurrentResourceKey = r.blob(MaximumCoordinateBytes)
	}
	if r.end() != nil {
		return ResourceContinuityResult{}, ErrProtocol
	}
	if _, err := EncodeResourceContinuityResult(v); err != nil {
		return ResourceContinuityResult{}, err
	}
	return v, nil
}

// ValidateResourceContinuityResponse checks exact scope/correlation and equality
// of the qualified resource keys. The host must still check its birth and guards.
func ValidateResourceContinuityResponse(checkID ID, request ResourceContinuityRequest, result ResourceContinuityResult) error {
	body, err := EncodeResourceContinuityRequest(request)
	if err != nil {
		return err
	}
	if _, err = EncodeResourceContinuityResult(result); err != nil {
		return err
	}
	digest, err := PublicRequestDigest(checkID, KindResourceContinuityRequest, body, nil)
	if err != nil || result.RequestDigest != digest || result.Accepted && !bytes.Equal(result.OriginalResourceKey, result.CurrentResourceKey) {
		return ErrProtocol
	}
	return nil
}
