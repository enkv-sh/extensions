package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Integration graphs belong to Extensions because these fixtures deliberately
// compile real plugin packages. Production component pins stay in Core.
func qualifiedIntegrationModfile(root, name string) string {
	return filepath.Join(filepath.Dir(root), "enkv-extensions/distribution/qualification/testmodules", name+".mod")
}

func qualifiedAssemblyModfile(root, suite, provider string) string {
	name := ""
	ordinary := ""
	if suite == "hermetic" {
		name = "hermetic"
		ordinary = filepath.Join(root, "tests/hermetic/hermetic.mod")
	}
	if suite == "live" && (provider == "aws" || provider == "gcp") {
		name = "live-" + provider
		ordinary = filepath.Join(root, "tests/live/providers", provider, "live.mod")
	}
	if name != "" {
		path := qualifiedIntegrationModfile(root, name)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			return path
		}
	}
	// Small synthetic source fixtures contain no real plugin imports. Their
	// ordinary graph remains authoritative; a missing real integration graph
	// cannot resolve its plugin imports through this dependency-free graph.
	return ordinary
}

func qualifiedModuleTestModfile(root, module string) (string, bool) {
	name := ""
	switch module {
	case "core":
		name = "hermetic"
	case "compositions/full":
		name = "full"
	}
	if name == "" {
		return "", false
	}
	path := qualifiedIntegrationModfile(root, name)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return "", false
	}
	return path, true
}

func isQualifiedIntegrationModfile(root, path string) bool {
	for _, name := range []string{"hermetic", "full", "live-aws", "live-gcp"} {
		if path == qualifiedIntegrationModfile(root, name) {
			return true
		}
	}
	return false
}

func checkQualifiedIntegrationGraph(ctx context.Context, root, module, input string, modules []resolvedModule) error {
	body, err := runGo(ctx, root, module, "mod", "edit", "-json", "-modfile="+input)
	if err != nil {
		return err
	}
	var definition struct {
		Module  struct{ Path string }
		Require []struct{ Path, Version string }
		Replace []json.RawMessage
	}
	if err := json.Unmarshal(body, &definition); err != nil {
		return err
	}
	if definition.Module.Path != modulePath(module) || len(definition.Replace) != 0 {
		return errors.New("integration manifest root or replacement differs")
	}

	approvalBody, err := os.ReadFile(strings.TrimSuffix(input, ".mod") + ".json")
	if err != nil {
		return err
	}
	var approval struct {
		Module       string `json:"module"`
		Dependencies []struct {
			Path    string `json:"path"`
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(approvalBody)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&approval); err != nil {
		return err
	}
	if approval.Module != definition.Module.Path {
		return errors.New("integration approval root differs")
	}
	expected := make(map[string]string, len(approval.Dependencies))
	for _, row := range approval.Dependencies {
		if row.Path == "" || row.Version == "" || expected[row.Path] != "" {
			return errors.New("integration approval has empty or duplicate dependency")
		}
		expected[row.Path] = row.Version
	}

	if err := checkQualifiedIntegrationModules(definition.Module.Path, expected, modules); err != nil {
		return err
	}
	for _, row := range modules {
		if owner, known := registeredModule(row.Path); known {
			if err := checkModuleSource(root, modules, owner.Selector); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkQualifiedIntegrationModules(main string, expected map[string]string, modules []resolvedModule) error {
	official := false
	for path := range expected {
		official = official || strings.HasPrefix(path, "enkv.sh/plugins/")
	}
	if !official {
		return errors.New("integration manifest omits its real plugin dependency")
	}
	seen := make(map[string]bool, len(modules))
	for _, row := range modules {
		if seen[row.Path] {
			return errors.New("integration graph repeats a module")
		}
		seen[row.Path] = true
		if row.Main {
			if row.Path != main || row.Version != "" || row.Replace != nil {
				return errors.New("integration main module differs")
			}
			continue
		}
		if expected[row.Path] == "" || expected[row.Path] != row.Version {
			return fmt.Errorf("integration dependency pin differs: %s", row.Path)
		}
		if row.Replace != nil {
			owner, known := registeredModule(row.Path)
			if !known || owner.Module != row.Path {
				return errors.New("integration external dependency was replaced")
			}
		}
	}
	if !seen[main] || len(seen) != len(expected)+1 {
		return errors.New("integration graph omits a pinned dependency")
	}
	return nil
}
