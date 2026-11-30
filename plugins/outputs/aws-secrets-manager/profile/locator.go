package profile

import (
	"bytes"
	"encoding/json"
	protocol "enkv.sh/sdk/protocols/output"
)

// Settings contains the public destination fields. ValueType defaults to string
// for ordinary source normalization.
// Account is twelve decimal digits and Region is in the local commercial-region list.
type Settings struct {
	Account   string `json:"account"`
	Region    string `json:"region"`
	ValueType string `json:"value_type,omitempty"`
}
type targetData struct {
	Account string `json:"account"`
	Region  string `json:"region"`
	Name    string `json:"name"`
}

// Value type selectors preserve the original binary behavior at zero.
const (
	ValueTypeBinary uint8 = 0
	ValueTypeString uint8 = 1
)

func canonicalSettings(raw []byte, historical bool) (Settings, []byte, error) {
	if len(raw) > protocol.MaximumSettingsBytes {
		return Settings{}, nil, ErrProfile
	}
	var s Settings
	if decodeObject(raw, map[string]*string{"account": &s.Account, "region": &s.Region, "value_type": &s.ValueType}, "value_type") != nil || !accountValid(s.Account) || !commercialRegions[s.Region] {
		return Settings{}, nil, ErrProfile
	}
	if s.ValueType == "" {
		// Only an absent field may retain the historical two-field image.
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields["value_type"] != nil {
			return Settings{}, nil, ErrProfile
		}
		if !historical {
			s.ValueType = "string"
		}
	}
	if s.ValueType != "" && s.ValueType != "string" && s.ValueType != "binary" {
		return Settings{}, nil, ErrProfile
	}
	b, err := json.Marshal(s)
	return s, b, err
}

// Derive validates a canonical destination and entry name, then returns owned
// target data for raw or padded-Base64 application encoding. It uses no
// credentials and retains no input aliases. Invalid input returns ErrProfile.
func Derive(d protocol.Destination, name string, encoding uint8) (protocol.Target, error) {
	if ValidateDestination(d) != nil {
		return protocol.Target{}, ErrProfile
	}
	s, _, err := canonicalSettings(d.CanonicalSettings, true)
	if err != nil {
		return protocol.Target{}, err
	}
	slot := "arn:aws:secretsmanager:" + s.Region + ":" + s.Account + ":secret:" + name
	if _, err := parsePlannedSlot(slot); err != nil {
		return protocol.Target{}, err
	}
	data, err := json.Marshal(targetData{s.Account, s.Region, name})
	if err != nil {
		return protocol.Target{}, err
	}
	t := protocol.Target{ServiceContractID: ServiceContractID, TargetContractID: TargetContractID, CanonicalTarget: slot, TargetData: data, PayloadEncoding: encoding, LocatorRequiresCreation: true, Capabilities: actions, WriteValueBounds: writeBounds(actions)}
	if s.ValueType == "string" {
		t.WriteSettings = []byte(`{"value_type":"string"}`)
	}
	if s.ValueType != "" {
		t.ConsumerParameters = []byte(`{"value_type":"` + s.ValueType + `"}`)
	}
	if !t.Valid() {
		return protocol.Target{}, ErrProfile
	}
	return t, nil
}

// ParseTarget checks the complete canonical target and retained deletion data.
// It does not contact the service; malformed or zero targets return ErrProfile.
func ParseTarget(t protocol.Target) (Target, error) {
	if _, err := ValueType(t); err != nil {
		return Target{}, ErrProfile
	}
	if !t.Valid() || t.ServiceContractID != ServiceContractID || t.TargetContractID != TargetContractID || !t.LocatorRequiresCreation || t.ConsumerLocator != "" || t.Capabilities & ^actions != 0 || t.CreateValueBounds != (protocol.PayloadBounds{}) || t.WriteValueBounds != writeBounds(t.Capabilities) {
		return Target{}, ErrProfile
	}
	var data targetData
	if decodeObject(t.TargetData, map[string]*string{"account": &data.Account, "region": &data.Region, "name": &data.Name}, "") != nil {
		return Target{}, ErrProfile
	}
	canonical, err := json.Marshal(data)
	if err != nil || !bytes.Equal(canonical, t.TargetData) {
		return Target{}, ErrProfile
	}
	slot := "arn:aws:secretsmanager:" + data.Region + ":" + data.Account + ":secret:" + data.Name
	parsed, err := parsePlannedSlot(slot)
	if err != nil || t.CanonicalTarget != slot {
		return Target{}, ErrProfile
	}
	return parsed, nil
}

// ResolveConsumerLocator checks that resource is the service-assigned ARN
// for this exact planned slot and returns its AWSCURRENT reference. A planned
// ARN alone is insufficient; relation failures return ErrProfile.
func ResolveConsumerLocator(t protocol.Target, resource string) (string, error) {
	parsed, err := ParseTarget(t)
	if err != nil {
		return "", err
	}
	owned, err := ParseOwnedInstance(resource)
	if err != nil || owned.Slot != parsed.Slot {
		return "", ErrProfile
	}
	return owned.ARN + "?stage=AWSCURRENT", nil
}

// Normalize defaults value_type to string and returns new
// canonical settings and fixed capabilities. It performs no service or
// credential lookup; unknown, duplicate or missing fields return ErrProfile.
func Normalize(raw []byte) (protocol.Destination, error) {
	_, canonical, err := canonicalSettings(raw, false)
	if err != nil {
		return protocol.Destination{}, err
	}
	return protocol.Destination{ConfigContractID: ConfigContractID, ServiceContractID: ServiceContractID, CanonicalSettings: canonical, Capabilities: actions}, nil
}

// ValidateDestination checks exact canonical bytes, contract identities and
// capabilities. External IAM policy is not a destination setting. It borrows d
// only for this call; invalid or zero destinations return ErrProfile.
func ValidateDestination(d protocol.Destination) error {
	if !d.Valid() || d.ConfigContractID != ConfigContractID || d.ServiceContractID != ServiceContractID || d.Capabilities != actions || d.Policy.Present() || len(d.Policy.Data) != 0 {
		return ErrProfile
	}
	_, canonical, err := canonicalSettings(d.CanonicalSettings, true)
	if err != nil || !bytes.Equal(canonical, d.CanonicalSettings) {
		return ErrProfile
	}
	return nil
}

// ValueType interprets this plugin's canonical write settings independently of
// entry encoding. Absence retains the released binary write semantics.
func ValueType(t protocol.Target) (uint8, error) {
	mode := ValueTypeBinary
	if len(t.WriteSettings) != 0 {
		if !bytes.Equal(t.WriteSettings, []byte(`{"value_type":"string"}`)) {
			return 0, ErrProfile
		}
		mode = ValueTypeString
	}
	if t.WriteSemanticsID != "" {
		return 0, ErrProfile
	}
	if len(t.ConsumerParameters) != 0 {
		expected := []byte(`{"value_type":"binary"}`)
		if mode == ValueTypeString {
			expected = []byte(`{"value_type":"string"}`)
		}
		if !bytes.Equal(t.ConsumerParameters, expected) {
			return 0, ErrProfile
		}
	}
	return mode, nil
}

// ResourceKey qualifies the canonical resource under this exact target contract.
// Encoding changes do not change the resource key.
func ResourceKey(record protocol.ResourceRecord) ([]byte, error) {
	t := protocol.Target{ServiceContractID: ServiceContractID, TargetContractID: record.TargetContractID, CanonicalTarget: record.CanonicalTarget, ConsumerLocator: record.ConsumerLocator, TargetData: record.TargetData, PayloadEncoding: record.PayloadEncoding, LocatorRequiresCreation: record.ConsumerLocator == "", Capabilities: actions, WriteValueBounds: writeBounds(actions)}
	parsed, err := ParseTarget(t)
	if err != nil {
		return nil, err
	}
	return []byte(parsed.Slot), nil
}
