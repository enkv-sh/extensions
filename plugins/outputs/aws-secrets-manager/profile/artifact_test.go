package profile

import (
	"encoding/hex"
	"enkv.sh/sdk/artifact"
	"enkv.sh/sdk/artifact/credentialroute"
	"os"
	"testing"
)

// full_only: false
func TestArtifactCredentialRecipeIdentities(t *testing.T) {
	raw, err := os.ReadFile("../cmd/enkv-output-aws-secrets-manager/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := artifact.DecodeDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Independently derived with Python hashlib from the descriptor domain,
	// big-endian JSON length and compact field-ordered descriptor JSON.
	id, err := d.Identity()
	if err != nil || id.String() != "98eb98328517ad26e1dbd7163ed2cb2738d17c7e4610e7b3198a51d8fb9019e4" {
		t.Fatal("independent exact descriptor identity", id, err)
	}
	route, err := credentialroute.Decode(d.Output.CredentialRoute)
	if err != nil {
		t.Fatal(err)
	}
	routeID, err := credentialroute.Identity(route)
	if err != nil || hex.EncodeToString(routeID[:]) != "6a9e5b236a8b4fcd66b1149679e1d77cf791bda023676896859e2db8e0f83f90" || route.Mode != credentialroute.ModeSDK {
		t.Fatal("independent standard discovery identity", err)
	}
}
