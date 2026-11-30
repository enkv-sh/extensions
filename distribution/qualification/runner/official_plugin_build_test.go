package main

import (
	"context"
	"debug/buildinfo"
	"enkv.sh/sdk/artifact"
	"path/filepath"
	"testing"
	"time"
)

// full_only: false
func TestPublicPluginBuildCommandCapturesFirstPartyExecutables(t *testing.T) {
	ctx, cancel := context.WithTimeout(cacheOnlyGoContext(t.Context()), 10*time.Minute)
	defer cancel()
	maintained := maintainedCloudflareRoot(t)
	tool := publicPluginBuildTool(t, ctx, maintained)
	cases := []struct {
		name, role, selector, command string
		selectors                     []string
		remote                        map[string]string
	}{
		{"local-random-secret", "generator", "plugins/local-random-secret", "enkv-generator-local-random-secret", []string{"protocols/generator", "sdk/generator", "plugins/local-random-secret"}, nil},
		{"cloudflare-account-token", "generator", "plugins/cloudflare", "enkv-generator-cloudflare", []string{"protocols/generator", "sdk/generator", "plugins/cloudflare"}, nil},
		{"generic-json", "manifest-generator", "plugins/manifest-generators/generic-json", "enkv-manifest-generic-json", []string{"protocols/manifest-generator", "sdk/manifest-generator", "plugins/manifest-generators/generic-json"}, nil},
		{"opentofu-tfvars-json", "manifest-generator", "plugins/manifest-generators/opentofu-tfvars-json", "enkv-manifest-opentofu-tfvars-json", []string{"protocols/manifest-generator", "sdk/manifest-generator", "plugins/manifest-generators/opentofu-tfvars-json"}, nil},
		{"aws-secrets-manager", "output", "plugins/aws-output", "enkv-output-aws-secrets-manager", []string{"protocols/output", "sdk/output", "plugins/aws-output"}, awsOutputPins},
		{"gcp-secret-manager", "output", "plugins/gcp-output", "enkv-output-gcp-secret-manager", []string{"protocols/output", "sdk/output", "plugins/gcp-output"}, gcpOutputPins},
		{"github-actions-repository", "output", "plugins/github-output", "enkv-output-github-repository", []string{"protocols/output", "sdk/output", "plugins/github-output"}, githubOutputPins},
		{"github-actions-organization", "output", "plugins/github-output", "enkv-output-github-organization", []string{"protocols/output", "sdk/output", "plugins/github-output"}, githubOutputPins},
		{"github-actions-environment", "output", "plugins/github-output", "enkv-output-github-environment", []string{"protocols/output", "sdk/output", "plugins/github-output"}, githubOutputPins},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			root := sourceFixtureRoot(t)
			selectors := append([]string{"sdk/artifact"}, test.selectors...)
			copyPublicModuleKit(t, maintained, root, selectors)
			resolved := map[string]string{}
			requiredCompiled := map[string]bool{}
			var directories []string
			for _, selector := range selectors {
				owner, err := sourcePath(root, selector)
				if err != nil {
					t.Fatal(err)
				}
				directories = append(directories, owner)
				row, ok := registeredModule(selector)
				if !ok {
					t.Fatal("public source owner missing", selector)
				}
				resolved[row.Module] = ""
				if selector != "sdk/examples/testservice" {
					requiredCompiled[row.Module] = true
				}
			}
			for path, version := range test.remote {
				resolved[path] = version
			}
			workspace := publicPluginBuildWorkspace(t, ctx, directories)
			owner, err := sourcePath(root, test.selector)
			if err != nil {
				t.Fatal(err)
			}
			main, ok := registeredModule(test.selector)
			if !ok {
				t.Fatal("first-party source owner missing")
			}
			destination := publicPluginBuildOutput(t)
			relativeCommand := "./cmd/" + test.command
			descriptor := filepath.Join(owner, "cmd", test.command, "plugin.json")
			runPublicPluginBuildCommand(t, ctx, tool, root, "-directory", owner, "-descriptor", descriptor, "-command", relativeCommand, "-workspace", workspace, "-output", destination)
			metadata, err := artifact.VerifyBuild(ctx, destination)
			if err != nil {
				t.Fatal(err)
			}
			checkPublicPluginBuildResolvedFacts(t, ctx, owner, workspace, metadata)
			_, executable := publicPluginBuildSelection(t, destination)
			info, err := buildinfo.ReadFile(executable)
			if err != nil {
				t.Fatal(err)
			}
			compiled := map[string]string{info.Main.Path: info.Main.Version}
			for _, module := range info.Deps {
				if _, exists := compiled[module.Path]; exists {
					t.Fatal("actual compiled owner repeated", module.Path)
				}
				version, known := resolved[module.Path]
				if !known {
					t.Fatal("first-party executable contains an unbound or private module", module.Path)
				}
				if version == "" {
					version = "(devel)"
				}
				if module.Version != version || module.Replace != nil {
					t.Fatal("actual first-party dependency differs from workspace or pinned owner", module.Path)
				}
				compiled[module.Path] = module.Version
			}
			for path := range requiredCompiled {
				if compiled[path] != "(devel)" {
					t.Fatal("first-party command omitted a required public compiled owner", path)
				}
			}
			checkPublicPluginBuildFacts(t, metadata, descriptor, test.name, test.role, main.Module, main.Module+"/cmd/"+test.command, resolved, compiled, executable)
		})
	}
}
