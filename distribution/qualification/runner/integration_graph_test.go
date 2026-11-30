package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// full_only: false
func TestQualifiedIntegrationGraphRequiresExactOwnerPins(t *testing.T) {
	const main = "enkv.sh/core"
	const plugin = "enkv.sh/plugins/manifest-generators/generic-json"
	const private = "example.test/renderer-private"
	pins := map[string]string{plugin: "v0.1.3", private: "v1.0.0"}
	graph := []resolvedModule{{Main: true, Path: main}, {Path: plugin, Version: "v0.1.3"}, {Path: private, Version: "v1.0.0"}}
	if err := checkQualifiedIntegrationModules(main, pins, graph); err != nil {
		t.Fatal(err)
	}
	for _, damage := range []string{"empty dependency", "omitted dependency", "changed pin", "extra dependency", "duplicate", "wrong main", "external replacement"} {
		t.Run(damage, func(t *testing.T) {
			actual := slices.Clone(graph)
			selected := pins
			switch damage {
			case "empty dependency":
				selected = map[string]string{}
			case "omitted dependency":
				actual = actual[:2]
			case "changed pin":
				actual[2].Version = "v1.0.1"
			case "extra dependency":
				actual = append(actual, resolvedModule{Path: "example.test/unknown", Version: "v1.0.0"})
			case "duplicate":
				actual = append(actual, actual[2])
			case "wrong main":
				actual[0].Path = "example.test/other"
			case "external replacement":
				actual[2].Replace = &resolvedModule{Dir: "/unreviewed"}
			}
			if err := checkQualifiedIntegrationModules(main, selected, actual); err == nil {
				t.Fatal("damaged integration graph admitted", damage)
			}
		})
	}
	// A private dependency upgrade changes only the Extensions-owned fixture pins.
	// The production Core requirements and their checks are a separate input.
	upgraded := slices.Clone(graph)
	upgraded[2].Version = "v1.0.1"
	upgradedPins := map[string]string{plugin: "v0.1.3", private: "v1.0.1"}
	if err := checkQualifiedIntegrationModules(main, upgradedPins, upgraded); err != nil {
		t.Fatal(err)
	}
}

// full_only: false
func TestQualifiedLiveFixturesKeepSelectedProviderClosure(t *testing.T) {
	root := testRepositoryRoot(t)
	bootstrap := repetitionTestBootstrap(t, root, t.TempDir())
	for _, provider := range []string{"aws", "gcp"} {
		t.Run(provider, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(cacheOnlyGoContext(t.Context()), 3*time.Minute)
			defer cancel()
			flags, closure, err := discoverAssembly(runGoEnvironment, ctx, root, "live", provider, bootstrap, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(flags, "-tags=netgo,enkv_"+provider) {
				t.Fatal("live provider selection tag missing", flags)
			}
			own := "enkv.sh/providers/" + provider
			sibling := "enkv.sh/providers/aws"
			if provider == "aws" {
				sibling = "enkv.sh/providers/gcp"
			}
			if !slices.Contains(closure.CompiledImports, own) {
				t.Fatal("selected adapter absent")
			}
			for _, name := range closure.CompiledImports {
				if name == sibling || strings.HasPrefix(name, sibling+"/") {
					t.Fatal("sibling provider reached selected live compiler graph", name)
				}
			}
			for _, row := range closure.ResolvedModules {
				if row.Path == sibling {
					t.Fatal("sibling provider reached selected live metadata graph")
				}
			}
		})
	}
}

// full_only: false
func TestCoreOwnedModuleInputsDoNotPinOfficialPlugins(t *testing.T) {
	root := testRepositoryRoot(t)
	paths := []string{"tests/hermetic/hermetic.mod", "tests/live/providers/aws/live.mod", "tests/live/providers/gcp/live.mod", "crypto/telemetry_test.mod", "providers/aws/telemetry_test.mod", "providers/gcp/telemetry_test.mod", "compositions/aws/test.mod", "compositions/gcp/test.mod", "compositions/full/test.mod"}
	for _, owner := range moduleSources {
		if owner.Sibling == "" {
			paths = append(paths, filepath.Join(owner.Directory, "go.mod"))
		}
	}
	for _, path := range paths {
		body, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			declaration, _, _ := strings.Cut(line, "//")
			for _, field := range strings.Fields(declaration) {
				if strings.HasPrefix(field, "enkv.sh/plugins/") {
					t.Fatal("Core-owned module input pins an official implementation", path, field)
				}
			}
		}
	}
}

// full_only: false
func TestOfficialPluginUnitGraphsUseTheirOwningPins(t *testing.T) {
	root := testRepositoryRoot(t)
	for _, module := range []string{"plugins/manifest-generators/generic-json", "plugins/github-output"} {
		t.Run(module, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(cacheOnlyGoContext(t.Context()), 2*time.Minute)
			defer cancel()
			if _, err := checkModule(ctx, root, module); err != nil {
				t.Fatal(err)
			}
		})
	}
}
