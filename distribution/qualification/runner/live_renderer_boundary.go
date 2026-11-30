package main

import (
	"fmt"
	"strings"
)

// Extensions selects the renderer modules admitted by its integration graphs.
// A private package needs no Core edit when the approved renderer imports it.
func qualifiedManifestRendererModule(path string) string {
	for _, module := range []string{genericJSONPath, openTofuJSONPath} {
		if withinModule(path, module) {
			return module
		}
	}
	return ""
}

func qualifiedManifestRendererRoot(path string) bool {
	return path != "" && qualifiedManifestRendererModule(path) == path
}

// Only the renderer's reachable, passive library closure can enter Core tests.
// Author serving, another plugin and provider dependencies remain outside it.
func qualifiedManifestRendererClosure(packages []compiledPackage) (map[string]bool, error) {
	byName := make(map[string]compiledPackage, len(packages))
	standard := make(map[string]bool, len(packages))
	for _, pkg := range packages {
		name, _, _ := strings.Cut(pkg.ImportPath, " [")
		byName[name], standard[name] = pkg, pkg.Standard
	}
	selected := map[string]bool{}
	var visit func(string, string) error
	visit = func(name, module string) error {
		if selected[name] {
			return nil
		}
		pkg, ok := byName[name]
		if !ok {
			return fmt.Errorf("approved renderer helper missing from compiled closure: %s", name)
		}
		selected[name] = true
		for _, imported := range pkg.Imports {
			imported, _, _ = strings.Cut(imported, " [")
			if standard[imported] || imported == manifestSDKPath || imported == manifestSDKPath+"/jsonwriter" {
				continue
			}
			if withinModule(imported, module) {
				if err := visit(imported, module); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("approved renderer %s imports %s outside its passive library closure", name, imported)
		}
		return nil
	}
	for name := range byName {
		if qualifiedManifestRendererRoot(name) {
			if err := visit(name, name); err != nil {
				return nil, err
			}
		}
	}
	for name := range byName {
		if qualifiedManifestRendererModule(name) != "" && !selected[name] {
			return nil, fmt.Errorf("unselected renderer package reached private assembly: %s", name)
		}
	}
	return selected, nil
}
