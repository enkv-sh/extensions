package awssm

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"enkv.sh/plugins/outputs/aws-secrets-manager/profile"
	protocol "enkv.sh/sdk/protocols/output"
)

// expectedAWSValue checks the selected AWS field independently of the writer.
func expectedAWSValue(body []byte, field string, want []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || len(fields) != 4 {
		return errors.New("invalid value request fields")
	}
	other := "SecretBinary"
	if field == "SecretBinary" {
		other = "SecretString"
	}
	if fields[field] == nil || fields[other] != nil {
		return errors.New("wrong AWS value field")
	}
	var value string
	if err := json.Unmarshal(fields[field], &value); err != nil {
		return err
	}
	got := []byte(value)
	if field == "SecretBinary" {
		decoded, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil {
			return err
		}
		got = decoded
	}
	if !bytes.Equal(got, want) {
		return errors.New("different AWS value")
	}
	return nil
}

// full_only: false
func TestAWSValueTypeDeliveredBytes(t *testing.T) {
	for _, test := range []struct {
		name, settings, field string
		encoding              uint8
		payload               []byte
	}{
		{"default/raw", ``, "SecretString", protocol.EncodingRaw, []byte("hello")},
		{"string/raw", `,"value_type":"string"`, "SecretString", protocol.EncodingRaw, []byte("hello")},
		{"string/base64", `,"value_type":"string"`, "SecretString", protocol.EncodingBase64, []byte("AP8=")},
		{"binary/raw", `,"value_type":"binary"`, "SecretBinary", protocol.EncodingRaw, []byte{0, 255}},
		{"binary/base64", `,"value_type":"binary"`, "SecretBinary", protocol.EncodingBase64, []byte("AP8=")},
		{"literal-base64", ``, "SecretString", protocol.EncodingRaw, []byte("aGVsbG8=")},
		{"unicode", ``, "SecretString", protocol.EncodingRaw, []byte("café 世界\u2028\u2029")},
		{"escaping", ``, "SecretString", protocol.EncodingRaw, []byte{'"', '\\', '\n', '\r', '\t', '\b', '\f', 0, 1, 31}},
		{"one-byte", ``, "SecretString", protocol.EncodingRaw, []byte{0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			command, policy := testCommand(t, test.payload)
			d, err := profile.Normalize([]byte(`{"account":"123456789012","region":"ap-southeast-2"` + test.settings + `}`))
			if err != nil {
				t.Fatal(err)
			}
			command.Target, err = profile.Derive(d, "enkv-output", test.encoding)
			if err != nil {
				t.Fatal(err)
			}
			posts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts++
				body, err := io.ReadAll(r.Body)
				if err != nil || expectedAWSValue(body, test.field, test.payload) != nil {
					t.Error("exact AWS field or delivered bytes differ")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ARN": testARN, "Name": "enkv-output", "VersionId": hex.EncodeToString(command.AttemptID[:]), "VersionStages": []string{"AWSCURRENT"}})
			}))
			defer server.Close()
			got, err := testImplementation(server).execute(t.Context(), command, policy, test.payload, testCredential(""))
			if err != nil || got.Class != protocol.ClassAcknowledged || posts != 1 {
				t.Fatal("write result", got, err, posts)
			}
		})
	}
	for _, body := range []string{
		`{"SecretBinary":"aGVsbG8=","ClientRequestToken":"t","SecretId":"s","VersionStages":[]}`,
		`{"SecretString":"hello","SecretBinary":"aGVsbG8=","SecretId":"s","VersionStages":[]}`,
		`{"ClientRequestToken":"t","SecretId":"s","VersionStages":[],"other":0}`,
	} {
		if expectedAWSValue([]byte(body), "SecretString", []byte("hello")) == nil {
			t.Fatal("independent field check accepted wrong, both or absent value fields")
		}
	}
}

// full_only: false
func TestAWSStringWriteRefusesInvalidBytesWithoutRequest(t *testing.T) {
	for _, payload := range [][]byte{nil, {0xff}, {0xc0, 0xaf}, {0xe2, 0x82}, bytes.Repeat([]byte{'a'}, MaximumRawValueBytes+1)} {
		implementation, command, policy, _, inputs := prepareActionFixture(t, protocol.ActionWriteValue, "123456789012")
		command.Target.WriteSettings = []byte(`{"value_type":"string"}`)
		command.Target.ConsumerParameters = nil
		command.PayloadLength = uint32(len(payload))
		if len(payload) == 0 || len(payload) > MaximumRawValueBytes {
			// The SDK enforces declared bounds before a prepared owner exists.
			calls := 0
			implementation.transport = closeTestTransport(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, errors.New("unexpected provider request")
			})
			owner, err := implementation.Prepare(t.Context(), preparationForTest(command), policy, inputs)
			if owner != nil {
				_ = owner.Close()
			}
			if err == nil || owner != nil || calls != 0 {
				t.Fatal("invalid length reached preparation", err, calls)
			}
			continue
		}
		calls := 0
		implementation.transport = closeTestTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("unexpected provider request")
		})
		owner, err := implementation.Prepare(t.Context(), preparationForTest(command), policy, inputs)
		if err != nil || owner == nil {
			t.Fatal("valid public declaration refused", err)
		}
		got, sendErr := owner.Send(t.Context(), payload)
		closeErr := owner.Close()
		if sendErr != nil || closeErr != nil || got.Class != protocol.ClassQualifiedNoEffect || got.Entry != protocol.EntryNotEntered || calls != 0 {
			t.Fatal("invalid text reached provider", got, sendErr, closeErr, calls)
		}
	}
	command, policy := testCommand(t, []byte("hello"))
	command.Target.WriteSettings = []byte(`{"value_type":"other"}`)
	implementation := testPublicImplementation(t)
	if _, err := implementation.CheckAction(t.Context(), actionForTest(command.ActionCheck()), policy); err == nil {
		t.Fatal("unknown value type admitted")
	}
}

// full_only: false
func TestAWSStringMaximumEscapingAndARN(t *testing.T) {
	name := strings.Repeat("A", 512)
	arn := "arn:aws:secretsmanager:ap-southeast-7:123456789012:secret:" + name + "-AbCd12"
	payload := bytes.Repeat([]byte{1}, MaximumRawValueBytes)
	body, err := putBody(arn, testID("attempt"), payload, profile.ValueTypeString)
	if err != nil || len(arn) != profile.MaximumOwnedARNBytes || len(body) != maximumBodyBytes || cap(body) != len(body) || expectedAWSValue(body, "SecretString", payload) != nil {
		t.Fatal("maximum body or exact allocation", len(body), cap(body), err)
	}
	defer clear(body)
	command, policy := testCommand(t, payload)
	d, err := profile.Normalize([]byte(`{"account":"123456789012","region":"ap-southeast-7"}`))
	if err != nil {
		t.Fatal(err)
	}
	command.Target, err = profile.Derive(d, name, protocol.EncodingRaw)
	if err != nil {
		t.Fatal(err)
	}
	command.OwnedInstance = arn
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != maximumBodyBytes || expectedAWSValue(body, "SecretString", payload) != nil {
			t.Error("maximum request lost bytes")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ARN": arn, "Name": name, "VersionId": hex.EncodeToString(command.AttemptID[:]), "VersionStages": []string{"AWSCURRENT"}})
	}))
	defer server.Close()
	got, err := testImplementation(server).execute(t.Context(), command, policy, payload, testCredential(""))
	if err != nil || got.Class != protocol.ClassAcknowledged || posts != 1 {
		t.Fatal("maximum request rejected by transport", got, err, posts)
	}
	for _, selector := range []uint8{profile.ValueTypeBinary, profile.ValueTypeString} {
		if _, err := putBody(arn, testID("attempt"), append(payload, 1), selector); err == nil {
			t.Fatal("one byte over accepted")
		}
	}
}
