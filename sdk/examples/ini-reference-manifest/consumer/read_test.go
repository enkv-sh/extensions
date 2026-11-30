package consumer

import (
	"strings"
	"testing"
)

// full_only: false
func TestConsumerRejectsDuplicateAndMalformedFields(t *testing.T) {
	for _, text := range []string{"", `x="y"`, "[app.manifest]\nformat=unquoted\n", "[app.manifest]\nformat=\"example/ini-reference/v3\"\nformat=\"other\"\n", "[app.manifest]\nformat=\"other\"\n"} {
		if _, err := Read(strings.NewReader(text)); err == nil {
			t.Fatal("malformed document accepted")
		}
	}
}

// full_only: false
func TestAWSConsumerHistoricalAbsenceAndExplicitMode(t *testing.T) {
	r := Reference{ServiceContract: "ENKV/OUTPUT/AWS-SECRETS-MANAGER/v1", TargetContract: "ENKV/OUTPUT/AWS-SECRETS-MANAGER/TARGET/v1", Locator: "arn:aws:secretsmanager:us-east-1:123456789012:secret:example-AbCdEf?stage=AWSCURRENT"}
	if mode, err := r.AWSValueType(); err != nil || mode != "binary" {
		t.Fatal("released absence lost binary meaning", mode, err)
	}
	r.ConsumerParameters = []byte(`{"value_type":"string"}`)
	if mode, err := r.AWSValueType(); err != nil || mode != "string" {
		t.Fatal("fresh string meaning", mode, err)
	}
	r.ConsumerParameters = nil
	r.TargetContract = "other/target"
	if _, err := r.AWSValueType(); err == nil {
		t.Fatal("absence gained meaning under another target contract")
	}
}
