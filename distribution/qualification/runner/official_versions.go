package main

func qualifiedPluginVersion(path string) string {
	switch path {
	case genericJSONPath, openTofuJSONPath,
		"enkv.sh/plugins/generators/cloudflare-account-token",
		"enkv.sh/plugins/generators/local-random-secret",
		"enkv.sh/plugins/outputs/aws-secrets-manager", "enkv.sh/plugins/outputs/gcp-secret-manager",
		"enkv.sh/plugins/outputs/github-actions":
		return "v0.1.3"
	default:
		return ""
	}
}
