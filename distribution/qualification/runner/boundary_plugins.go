package main

import "errors"

func checkGitHubOutputPlugin(modules []resolvedModule, packages []compiledPackage) error {
	return checkOutputPluginModules("plugins/github-output", modules, packages, githubOutputPins, "golang.org/x/crypto/nacl/box")
}

func checkCloudflarePlugin(modules []resolvedModule, packages []compiledPackage) error {
	protocols, helpers, artifacts := 0, 0, 0
	for _, module := range modules {
		switch module.Path {
		case "enkv.sh/plugins/generators/cloudflare-account-token":
		case "enkv.sh/sdk/artifact":
			if module.Version != "v0.1.3" || module.Replace == nil || module.Replace.Path != "../../../sdk/artifact" || module.Replace.Version != "" {
				return errors.New("Cloudflare artifact dependency identity differs")
			}
			artifacts++
		case generatorSDKPath:
			if module.Version != "v0.1.3" || module.Replace == nil || module.Replace.Path != "../../../sdk/generator" || module.Replace.Version != "" {
				return errors.New("Cloudflare SDK dependency identity differs")
			}
			helpers++
		case "enkv.sh/sdk/protocols/generator":
			if module.Version != "v0.1.3" || module.Replace == nil || module.Replace.Path != "../../../sdk/protocols/generator" || module.Replace.Version != "" {
				return errors.New("Cloudflare protocol dependency identity differs")
			}
			protocols++
		default:
			return errors.New("Cloudflare plugin has an unreviewed module dependency")
		}
	}
	if protocols != 1 || helpers != 1 || artifacts != 1 {
		return errors.New("Cloudflare protocol dependency identity differs")
	}
	for _, p := range packages {
		if p.Standard || withinModule(p.ImportPath, "enkv.sh/plugins/generators/cloudflare-account-token") || withinModule(p.ImportPath, "enkv.sh/sdk/protocols/generator") || withinModule(p.ImportPath, generatorSDKPath) || p.ImportPath == "enkv.sh/sdk/artifact" || p.ImportPath == "enkv.sh/sdk/artifact/credentialroute" {
			continue
		}
		return errors.New("Cloudflare plugin imports an unreviewed package")
	}
	return nil
}

func checkQualifiedPluginBoundary(directory string, modules []resolvedModule, packages []compiledPackage) (bool, error) {
	if directory == "plugins/cloudflare" {
		return true, checkCloudflarePlugin(modules, packages)
	}
	if directory == "plugins/github-output" {
		return true, checkGitHubOutputPlugin(modules, packages)
	}
	if directory == "plugins/aws-output" {
		return true, checkOutputPluginModules("plugins/aws-output", modules, packages, awsOutputPins,
			"github.com/aws/aws-sdk-go-v2/aws", "github.com/aws/aws-sdk-go-v2/aws/signer/v4", "github.com/aws/aws-sdk-go-v2/config", "github.com/aws/aws-sdk-go-v2/credentials/endpointcreds", "github.com/aws/aws-sdk-go-v2/aws/retry", "github.com/aws/aws-sdk-go-v2/aws/transport/http", "github.com/aws/smithy-go/logging", "github.com/aws/smithy-go/middleware", "github.com/aws/smithy-go/transport/http")
	}
	if directory == "plugins/gcp-output" {
		return true, checkOutputPluginModules("plugins/gcp-output", modules, packages, gcpOutputPins,
			"google.golang.org/api/secretmanager/v1", "google.golang.org/api/option", "google.golang.org/api/googleapi", "cloud.google.com/go/auth", "cloud.google.com/go/auth/credentials")
	}
	return false, nil
}

func qualifiedPluginDependencies(owner string) (string, map[string]string, map[string]string) {
	switch owner {
	case "plugins/local-random-secret":
		return "enkv.sh/plugins/generators/local-random-secret", map[string]string{"enkv.sh/sdk/artifact": "../../../sdk/artifact", generatorSDKPath: "../../../sdk/generator", cloudflareProtocolPath: "../../../sdk/protocols/generator"}, nil
	case "plugins/manifest-generators/generic-json":
		return genericJSONPath, map[string]string{"enkv.sh/sdk/artifact": "../../../sdk/artifact", manifestSDKPath: "../../../sdk/manifest-generator", "enkv.sh/sdk/protocols/manifest-generator": "../../../sdk/protocols/manifest-generator"}, nil
	case "plugins/manifest-generators/opentofu-tfvars-json":
		return openTofuJSONPath, map[string]string{"enkv.sh/sdk/artifact": "../../../sdk/artifact", manifestSDKPath: "../../../sdk/manifest-generator", "enkv.sh/sdk/protocols/manifest-generator": "../../../sdk/protocols/manifest-generator"}, nil
	}
	return "", nil, nil
}

func qualifiedPluginClosedDependencies(module string) ([]string, bool) {
	dependencies, ok := map[string][]string{
		"plugins/github-output": {"protocols/output", "sdk/output", "sdk/artifact"},
		"plugins/aws-output":    {"protocols/output", "sdk/output", "sdk/artifact"},
		"plugins/gcp-output":    {"protocols/output", "sdk/output", "sdk/artifact"},
	}[module]
	return dependencies, ok
}
