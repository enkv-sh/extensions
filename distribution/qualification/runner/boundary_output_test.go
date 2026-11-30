package main

import "testing"

// full_only: false
func TestGitHubOutputBoundaryPinsSealedBoxOnly(t *testing.T) {
	modules := []resolvedModule{{Path: "enkv.sh/plugins/outputs/github-actions"},
		{Path: "enkv.sh/sdk/artifact", Version: "v0.1.3", Replace: &resolvedModule{Path: "../../../sdk/artifact"}},
		{Path: outputSDKPath, Version: "v0.1.3", Replace: &resolvedModule{Path: "../../../sdk/output"}},
		{Path: "enkv.sh/sdk/protocols/output", Version: "v0.1.3", Replace: &resolvedModule{Path: "../../../sdk/protocols/output"}},
		{Path: "golang.org/x/crypto", Version: "v0.33.0"}, {Path: "golang.org/x/net", Version: "v0.35.0"},
		{Path: "golang.org/x/sys", Version: "v0.33.0"}, {Path: "golang.org/x/term", Version: "v0.29.0"},
		{Path: "golang.org/x/text", Version: "v0.22.0"}}
	packages := []compiledPackage{{ImportPath: "enkv.sh/plugins/outputs/github-actions/internal/github", Imports: []string{"enkv.sh/sdk/protocols/output", "golang.org/x/crypto/nacl/box", "net/http"}},
		{ImportPath: "enkv.sh/sdk/protocols/output"}, {ImportPath: "golang.org/x/crypto/nacl/box"}, {ImportPath: "net/http", Standard: true}}
	if err := checkBoundary("plugins/github-output", modules, packages); err != nil {
		t.Fatal(err)
	}
	bad := append([]compiledPackage(nil), packages...)
	bad[0].Imports = append([]string(nil), bad[0].Imports...)
	bad[0].Imports = append(bad[0].Imports, "github.com/aws/aws-sdk-go-v2/service/secretsmanager")
	if checkBoundary("plugins/github-output", modules, bad) == nil {
		t.Fatal("GitHub plugin admitted an unrelated SDK")
	}
}

// full_only: false
func TestProviderOutputBoundaryPinsOneSendClients(t *testing.T) {
	for _, tc := range []struct {
		directory, direct string
		pins              map[string]string
	}{
		{"plugins/aws-output", "github.com/aws/aws-sdk-go-v2/aws/signer/v4", awsOutputPins},
		{"plugins/gcp-output", "google.golang.org/api/secretmanager/v1", gcpOutputPins},
		{"plugins/github-output", "golang.org/x/crypto/nacl/box", githubOutputPins},
	} {
		t.Run(tc.directory, func(t *testing.T) {
			modules := []resolvedModule{{Path: modulePath(tc.directory)},
				{Path: "enkv.sh/sdk/artifact", Version: "v0.1.3", Replace: &resolvedModule{Path: "../../../sdk/artifact"}},
				{Path: outputSDKPath, Version: "v0.1.3", Replace: &resolvedModule{Path: "../../../sdk/output"}},
				{Path: "enkv.sh/sdk/protocols/output", Version: "v0.1.3", Replace: &resolvedModule{Path: "../../../sdk/protocols/output"}}}
			for path, version := range tc.pins {
				modules = append(modules, resolvedModule{Path: path, Version: version})
			}
			packages := []compiledPackage{{ImportPath: modulePath(tc.directory) + "/internal/provider", Imports: []string{"enkv.sh/sdk/protocols/output", tc.direct}},
				{ImportPath: tc.direct}, {ImportPath: "enkv.sh/sdk/protocols/output"}}
			if err := checkBoundary(tc.directory, modules, packages); err != nil {
				t.Fatal(err)
			}
			var discovery []string
			switch tc.directory {
			case "plugins/aws-output":
				discovery = []string{"github.com/aws/aws-sdk-go-v2/config", "github.com/aws/aws-sdk-go-v2/credentials/endpointcreds", "github.com/aws/aws-sdk-go-v2/aws/retry", "github.com/aws/aws-sdk-go-v2/aws/transport/http", "github.com/aws/smithy-go/logging", "github.com/aws/smithy-go/middleware", "github.com/aws/smithy-go/transport/http"}
			case "plugins/gcp-output":
				discovery = []string{"cloud.google.com/go/auth", "cloud.google.com/go/auth/credentials"}
			}
			for _, imported := range discovery {
				withDiscovery := append([]compiledPackage(nil), packages...)
				withDiscovery[0].Imports = append(append([]string(nil), packages[0].Imports...), imported)
				withDiscovery = append(withDiscovery, compiledPackage{ImportPath: imported})
				if err := checkBoundary(tc.directory, modules, withDiscovery); err != nil {
					t.Fatal("pinned credential discovery dependency refused", imported, err)
				}
			}
			bad := append([]resolvedModule(nil), modules...)
			bad[2].Version = "v999.0.0"
			if checkBoundary(tc.directory, bad, packages) == nil {
				t.Fatal("dependency drift admitted")
			}
			for _, condition := range []string{"missing", "duplicate", "version", "replacement", "unknown"} {
				changed := append([]resolvedModule(nil), modules...)
				switch condition {
				case "missing":
					changed = changed[:len(changed)-1]
				case "duplicate":
					changed = append(changed, changed[3])
				case "version":
					changed[3].Version = "v999.0.0"
				case "replacement":
					changed[3].Replace = &resolvedModule{Path: "../substituted"}
				case "unknown":
					changed[3].Path = "example.invalid/dependency"
				}
				if checkBoundary(tc.directory, changed, packages) == nil {
					t.Fatal("output resolved graph drift admitted", condition)
				}
			}
			badPackages := append([]compiledPackage(nil), packages...)
			badPackages[0].Imports = append(append([]string(nil), packages[0].Imports...), "github.com/aws/aws-sdk-go-v2/service/secretsmanager")
			if checkBoundary(tc.directory, modules, badPackages) == nil {
				t.Fatal("unreviewed service client admitted")
			}
		})
	}
}
