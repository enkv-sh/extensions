package awssm

import (
	"bytes"
	"net/http"
	"testing"

	"enkv.sh/sdk/output"
)

// full_only: false
func TestRequestGuardRefusalClosesOwnedBody(t *testing.T) {
	wire := []byte("private wire rejected before handoff")
	owner := output.TakeRequestBody(wire)
	req, err := http.NewRequest(http.MethodPost, "https://unapproved.invalid/", owner)
	if err != nil {
		t.Fatal(err)
	}
	guard := &operationTransport{endpoint: "https://secretsmanager.ap-southeast-2.amazonaws.com", operation: "PutSecretValue"}
	if reply, err := guard.RoundTrip(req); reply != nil || err == nil {
		t.Fatal("unapproved request passed")
	}
	if !bytes.Equal(wire, make([]byte, len(wire))) {
		t.Fatal("guard retained rejected storage")
	}
}

// full_only: false
func TestRequestGuardKeepsOperationBodyLimits(t *testing.T) {
	for _, test := range []struct {
		operation string
		limit     int
	}{
		{"CreateSecret", maximumCreateBodyBytes},
		{"DeleteSecret", maximumDeleteBodyBytes},
		{"PutSecretValue", maximumBodyBytes},
	} {
		t.Run(test.operation, func(t *testing.T) {
			wire := bytes.Repeat([]byte{'x'}, test.limit+1)
			owner := output.TakeRequestBody(wire)
			req, err := http.NewRequest(http.MethodPost, "https://secretsmanager.ap-southeast-2.amazonaws.com/", owner)
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = int64(len(wire))
			req.Close, req.ProtoMajor = true, 1
			req.Header.Set("Content-Type", "application/x-amz-json-1.1")
			req.Header.Set("X-Amz-Target", "secretsmanager."+test.operation)
			req.Header.Set("Authorization", "synthetic-signature")
			req.Header.Set("X-Amz-Date", "20261129T000000Z")
			calls := 0
			guard := &operationTransport{endpoint: "https://secretsmanager.ap-southeast-2.amazonaws.com", operation: test.operation,
				base: closeTestTransport(func(*http.Request) (*http.Response, error) { calls++; return nil, nil })}
			if reply, err := guard.RoundTrip(req); reply != nil || err == nil || calls != 0 || guard.didEnter() {
				t.Fatal("over-limit body entered transport")
			}
			if !bytes.Equal(wire, make([]byte, len(wire))) {
				t.Fatal("refused body was not cleared")
			}
		})
	}
}
