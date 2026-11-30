package manifest

import (
	"bytes"
	"strings"
	"testing"
)

// full_only: false
func TestConsumerParametersEnvelope(t *testing.T) {
	for _, body := range []string{"", `{"number":9007199254740993,"decimal":1.00}`, `{"locator":"nested","object":{"a":1},"array":[true,null]}`, `{"\ud83d\ude00":"ok"}`, `{"x":"` + strings.Repeat("a", 2040) + `"}`} {
		if failure := ValidateConsumerParameters([]byte(body)); failure != "" {
			t.Errorf("valid object refused: %q %s", body, failure)
		}
	}
	for _, body := range []string{`{}`, ` {"x":1}`, `{"x":1} `, `{"x": 1}`, `[]`, `null`, `{"x":1,"\u0078":2}`, `{"nested":{"x":1,"x":2}}`, `{"x":"\ud800"}`, `{"x":"\udc00"}`, `{"x":1}x`} {
		if failure := ValidateConsumerParameters([]byte(body)); failure == "" {
			t.Errorf("invalid object accepted: %q", body)
		}
	}
	if failure := ValidateConsumerParameters([]byte(`{"x":"` + strings.Repeat("a", 2041) + `"}`)); failure != LimitExceeded {
		t.Fatal("first excess", failure)
	}
	if failure := ValidateConsumerParameters([]byte{'{', '"', 'x', '"', ':', '"', 255, '"', '}'}); failure != InvalidUTF8 {
		t.Fatal("invalid Unicode", failure)
	}
}

// full_only: false
func TestConsumerParametersBorrowedCopy(t *testing.T) {
	p := fixtureProjection()
	fixtureSecret(p)
	body := []byte(`{"unknown":9007199254740993}`)
	p.Entries[0].Destinations[0].ConsumerParameters = body
	e, _ := Borrow(p).Entry(0)
	d, _ := e.Destination(0)
	copied := make([]byte, d.ConsumerParametersLength())
	if n, f := d.CopyConsumerParameters(0, copied); n != len(body) || f != "" || !bytes.Equal(copied, body) {
		t.Fatal("consumer bytes changed", n, f)
	}
	copied[2] = 'X'
	if body[2] != 'u' {
		t.Fatal("consumer copy aliases projection")
	}
	if _, f := d.CopyConsumerParameters(-1, copied); f != InvalidInput {
		t.Fatal("bad offset", f)
	}
	if _, f := (DestinationView{}).CopyConsumerParameters(0, copied); f != InvalidInput {
		t.Fatal("invalid view", f)
	}
}
