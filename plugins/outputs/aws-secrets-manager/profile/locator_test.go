package profile

import (
	protocol "enkv.sh/sdk/protocols/output"
	"strings"
	"testing"
)

// full_only: false
func TestDeriveAndResolveExactAssignedARN(t *testing.T) {
	d, err := Normalize([]byte(`{"account":"123456789012","region":"us-east-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TOKEN", "name-AbCd12", strings.Repeat("A", 512)} {
		for _, encoding := range []uint8{protocol.EncodingRaw, protocol.EncodingBase64} {
			target, err := Derive(d, name, encoding)
			if err != nil || target.ConsumerLocator != "" || !target.LocatorRequiresCreation {
				t.Fatal("creation must supply assigned locator", err)
			}
			slot := "arn:aws:secretsmanager:us-east-1:123456789012:secret:" + name
			if target.CanonicalTarget != slot {
				t.Fatal("planned target drift")
			}
			for _, resource := range []string{"", slot, slot + "-AbCd12", "arn:aws:secretsmanager:us-east-1:111111111111:secret:" + name + "-AbCd12", slot + "-bad!12"} {
				locator, err := ResolveConsumerLocator(target, resource)
				valid := resource == slot+"-AbCd12"
				if (err == nil) != valid || valid && locator != resource+"?stage=AWSCURRENT" {
					t.Fatal("exact qualified resource relation", resource, locator, err)
				}
			}
		}
	}
	for _, raw := range []string{`{"account":"012","region":"us-east-1"}`, `{"account":"123456789012","region":"us-gov-west-1"}`, `{"account":"123456789012"}`, `{"account":"123456789012","unknown":"us-east-1"}`} {
		if _, err := Normalize([]byte(raw)); err == nil {
			t.Fatal("invalid destination accepted", raw)
		}
	}
	for _, name := range []string{"", "bad:name", "bad name", strings.Repeat("A", 513)} {
		if _, err := Derive(d, name, protocol.EncodingRaw); err == nil {
			t.Fatal("invalid name accepted", name)
		}
	}
}

// full_only: false
func TestValueTypeCanonicalSourceAndRecovery(t *testing.T) {
	for _, test := range []struct {
		name, source, canonical string
		selector                uint8
	}{
		{"default", `{"account":"123456789012","region":"us-east-1"}`, `{"account":"123456789012","region":"us-east-1","value_type":"string"}`, 1},
		{"string", `{"value_type":"string","region":"us-east-1","account":"123456789012"}`, `{"account":"123456789012","region":"us-east-1","value_type":"string"}`, 1},
		{"binary", `{"account":"123456789012","region":"us-east-1","value_type":"binary"}`, `{"account":"123456789012","region":"us-east-1","value_type":"binary"}`, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			d, err := Normalize([]byte(test.source))
			if err != nil || string(d.CanonicalSettings) != test.canonical || ValidateDestination(d) != nil {
				t.Fatal("canonical destination", err)
			}
			target, err := Derive(d, "TOKEN", protocol.EncodingRaw)
			selector, modeErr := ValueType(target)
			if err != nil || modeErr != nil || selector != test.selector {
				t.Fatal("selected value type", selector, err)
			}
			historical := d
			historical.CanonicalSettings = []byte(`{"account":"123456789012","region":"us-east-1"}`)
			if ValidateDestination(historical) != nil {
				t.Fatal("exact original destination refused")
			}
			oldTarget, err := Derive(historical, "TOKEN", protocol.EncodingRaw)
			if err != nil || len(oldTarget.WriteSettings) != 0 || len(oldTarget.ConsumerParameters) != 0 || oldTarget.WriteSemanticsID != "" || oldTarget.CanonicalTarget != target.CanonicalTarget || string(oldTarget.TargetData) != string(target.TargetData) || oldTarget.TargetContractID != target.TargetContractID {
				t.Fatal("historical field or physical identity changed", err)
			}
		})
	}
	for _, value := range []string{`null`, `""`, `"String"`, `"BINARY"`, `"unknown"`, `1`, `true`, `[]`, `{}`} {
		raw := `{"account":"123456789012","region":"us-east-1","value_type":` + value + `}`
		if _, err := Normalize([]byte(raw)); err == nil {
			t.Fatal("invalid value type admitted", value)
		}
	}
	for _, raw := range []string{
		`{"account":"123456789012","region":"us-east-1","value_type":"string","value_type":"binary"}`,
		`{"account":"123456789012","region":"us-east-1","value_type":"string","unknown":"x"}`,
		`{"account":null,"region":"us-east-1"}`,
		`{"account":"123456789012","region":null}`,
	} {
		if _, err := Normalize([]byte(raw)); err == nil {
			t.Fatal("invalid settings admitted")
		}
	}
	d, err := Normalize([]byte(`{"account":"123456789012","region":"us-east-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	settings := `{"account":"123456789012","region":"us-east-1"}`
	atBound := settings + strings.Repeat(" ", protocol.MaximumSettingsBytes-len(settings))
	if _, err := Normalize([]byte(atBound)); err != nil {
		t.Fatal("settings at bound refused", err)
	}
	if _, err := Normalize([]byte(atBound + " ")); err == nil {
		t.Fatal("settings beyond bound admitted")
	}
	d.CanonicalSettings = []byte(`{"region":"us-east-1","account":"123456789012"}`)
	if ValidateDestination(d) == nil {
		t.Fatal("noncanonical historical destination admitted")
	}
}
