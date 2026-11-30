package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

// full_only: false
func TestQualifiedLiveRendererAllowsPrivatePureHelper(t *testing.T) {
	root := sourceFixtureRoot(t)
	renderer, _ := registeredModule(genericJSONPath)
	sdk, _ := registeredModule(manifestSDKPath)
	core := "package core\n"
	corePath := writeLocalGoFixture(t, root, "core/core.go", core)
	writeLocalGoFixture(t, root, "core/core_test.go", "package core\nimport (_ \""+genericJSONPath+"\"; _ \"enkv.sh/providers/aws\")\n")
	writeLocalGoFixture(t, root, "core/go.mod", "module enkv.sh/core\n\ngo 1.27.0\nrequire (\n"+genericJSONPath+" v0.1.3\n"+manifestSDKPath+" v0.1.3\nenkv.sh/providers/aws v0.1.3\n)\n")
	writeLocalGoFixture(t, root, "providers/aws/go.mod", "module enkv.sh/providers/aws\n\ngo 1.27.0\n")
	writeLocalGoFixture(t, root, "providers/aws/provider.go", "package aws\n")
	writeLocalGoFixture(t, root, renderer.Selector+"/go.mod", "module "+genericJSONPath+"\n\ngo 1.27.0\nrequire "+manifestSDKPath+" v0.1.3\n")
	writeLocalGoFixture(t, root, renderer.Selector+"/renderer.go", "package genericjson\nimport \""+genericJSONPath+"/encoding\"\nvar Encode = encoding.Encode\n")
	writeLocalGoFixture(t, root, renderer.Selector+"/encoding/encode.go", "package encoding\nimport \""+manifestSDKPath+"/jsonwriter\"\nfunc Encode(v any) ([]byte,error) { return jsonwriter.Encode(v) }\n")
	writeLocalGoFixture(t, root, sdk.Selector+"/go.mod", "module "+manifestSDKPath+"\n\ngo 1.27.0\n")
	writeLocalGoFixture(t, root, sdk.Selector+"/jsonwriter/encode.go", "package jsonwriter\nimport \"encoding/json\"\nfunc Encode(v any) ([]byte,error) { return json.Marshal(v) }\n")
	modules, packages, err := listClosure(runGoEnvironment, cacheOnlyGoContext(t.Context()), root, "core", []string{"-mod=readonly"}, true, ".")
	if err != nil {
		t.Fatal("real selected live compiler closure", err)
	}
	pins := map[string]string{genericJSONPath: "v0.1.3", manifestSDKPath: "v0.1.3", "enkv.sh/providers/aws": "v0.1.3"}
	if err := checkQualifiedIntegrationModules("enkv.sh/core", pins, modules); err != nil {
		t.Fatal("Extensions approval", err)
	}
	if !slices.ContainsFunc(packages, func(p compiledPackage) bool { return p.ImportPath == genericJSONPath+"/encoding" }) {
		t.Fatal("compiler omitted the real helper")
	}
	for _, boundary := range []struct {
		name  string
		check func() error
	}{
		{"sdk", func() error { return checkSDKBoundaries("live", modules, packages) }},
		{"offline-live-selected-imports", func() error { return checkLivePackageBoundary("aws", modules, packages) }},
	} {
		t.Run(boundary.name, func(t *testing.T) {
			if err := boundary.check(); err != nil {
				t.Fatal("approved renderer private helper refused", err)
			}
		})
	}
	for _, imported := range []string{manifestSDKPath + "/native", "enkv.sh/plugins/unreviewed/encoding", "enkv.sh/providers/aws"} {
		t.Run("unapproved-import/"+imported, func(t *testing.T) {
			changed := slices.Clone(packages)
			for at, p := range changed {
				if p.ImportPath == genericJSONPath+"/encoding" {
					p.Imports = []string{imported}
					changed[at] = p
				}
			}
			changed = append(changed, compiledPackage{ImportPath: imported})
			if checkLivePackageBoundary("aws", modules, changed) == nil {
				t.Fatal("renderer helper admitted an unrelated or serving dependency")
			}
		})
	}
	t.Run("unauthorized-module", func(t *testing.T) {
		changed := append(slices.Clone(modules), resolvedModule{Path: "example.test/unapproved", Version: "v1.0.0"})
		if checkQualifiedIntegrationModules("enkv.sh/core", pins, changed) == nil {
			t.Fatal("Extensions approval admitted another module")
		}
	})
	t.Run("nested-module", func(t *testing.T) {
		changed := append(slices.Clone(modules), resolvedModule{Path: genericJSONPath + "/encoding", Version: "v0.1.3"})
		if checkLivePackageBoundary("aws", changed, packages) == nil {
			t.Fatal("renderer helper allowance admitted another module")
		}
	})
	t.Run("production-core", func(t *testing.T) {
		if checkCustodyImports(packages, false, "aws") == nil {
			t.Fatal("renderer reached Core production")
		}
	})
	t.Run("direct-Core-test-helper-import", func(t *testing.T) {
		changed := slices.Clone(packages)
		for at, p := range changed {
			name, _, _ := strings.Cut(p.ImportPath, " [")
			if name == "enkv.sh/core" && p.ForTest == "enkv.sh/core" {
				p.Imports = append(slices.Clone(p.Imports), genericJSONPath+"/encoding")
				changed[at] = p
			}
		}
		if checkLivePackageBoundary("aws", modules, changed) == nil {
			t.Fatal("Core test imported renderer internals directly")
		}
	})
	after, err := os.ReadFile(corePath)
	if err != nil || !bytes.Equal(after, []byte(core)) {
		t.Fatal("renderer helper required a Core source edit", err)
	}
}
