package nativeprocess

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	observer "enkv.sh/core/testsupport/nativeprocess"
	"enkv.sh/sdk/artifact"
	artifactbuild "enkv.sh/sdk/artifact/build"
)

// Only private copies receive the loopback transport and the B input alias.
// Both use the official AWS implementation, protocol, target and write semantics.
func nativeAWSReleaseBuild(t *testing.T, endpoint string, alias bool) (artifact.LocalPlugin, artifact.Metadata) {
	t.Helper()
	root := nativeRepository(t)
	source := nativeGeneratedSourcePath(root, "plugins/aws-output")
	directory := filepath.Join(nativeGeneratedPrivateDirectory(t), "aws-secrets-manager")
	if err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(directory, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if !entry.Type().IsRegular() {
			return fs.ErrInvalid
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, body, 0600)
	}); err != nil {
		t.Fatal("private AWS source copy", err)
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal("private AWS source directory", err)
	}
	directory = resolved
	nativeExtensionRewrite(t, filepath.Join(directory, "internal/awssm/client.go"), "return Implementation{transport:", fmt.Sprintf("return Implementation{endpoint: %q, transport:", endpoint))
	descriptor := "cmd/enkv-output-aws-secrets-manager/plugin.json"
	if alias {
		nativeExtensionRewrite(t, filepath.Join(directory, "profile/locator.go"), "if s.ValueType == \"\" {", "if !historical && s.ValueType == \"text\" { s.ValueType = \"string\" }\n\tif s.ValueType == \"\" {")
		nativeExtensionRewrite(t, filepath.Join(directory, descriptor), "\"version\": \"0.1.3\"", "\"version\": \"0.1.4\"")
	}
	workspace := nativePluginWorkspace(t, []string{directory, nativeGeneratedSourcePath(root, "sdk/artifact"), nativeGeneratedSourcePath(root, "sdk/output"), nativeGeneratedSourcePath(root, "protocols/output")})
	destination := filepath.Join(nativeGeneratedPrivateDirectory(t), "build")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	marker, err := artifactbuild.Run(ctx, artifactbuild.Config{Directory: directory, Descriptor: descriptor, Command: "./cmd/enkv-output-aws-secrets-manager", Output: destination, Workspace: workspace})
	if err != nil {
		t.Fatal("private AWS release build", err)
	}
	metadata, err := artifact.VerifyBuild(ctx, destination)
	identity, identityErr := metadata.Identity()
	if err != nil || identityErr != nil || identity != marker.Artifact || metadata.Name != "aws-secrets-manager" || metadata.Role != "output" {
		t.Fatal("private AWS release identity", err, identityErr)
	}
	return artifact.LocalPlugin{Name: metadata.Name, Directory: destination}, metadata
}

// The same current CLI rejects an input under AWS A and accepts it under AWS B.
// B derives the already published canonical record, so all retained publication
// facts and the remote version must stay unchanged.
// full_only: false
func TestFrozenCLIActualAWSPluginAliasAcrossBuilds(t *testing.T) {
	cli, _ := workflowBuildExecutables(t, false)
	beforeCLI, err := artifact.ExecutableIdentity(t.Context(), cli)
	if err != nil {
		t.Fatal(err)
	}
	nativeExtensionAuthorEnvironment(t)
	output := newNativePublicationServer(t)
	a, am := nativeAWSReleaseBuild(t, output.server.URL, false)
	b, bm := nativeAWSReleaseBuild(t, output.server.URL, true)
	aid, aerr := am.Identity()
	bid, berr := bm.Identity()
	if aerr != nil || berr != nil || aid == bid || am.Executable.SHA256 == bm.Executable.SHA256 {
		t.Fatal("AWS A/B release identities did not differ", aerr, berr)
	}
	t.Logf("frozen CLI sha256=%s length=%d privateAWSA=%s executableA=%s privateAWSB=%s executableB=%s", beforeCLI.SHA256, beforeCLI.Length, aid, am.Executable.SHA256, bid, bm.Executable.SHA256)
	s := newWorkflowServer(t, "aws", false)
	s.childLimit, s.requestLimit, s.objectLimit = 16, 16*workflowChildRequestLimit, 512
	path := filepath.Join(t.TempDir(), "configuration.json")
	if err := os.WriteFile(path, workflowSetup(t, s, false), 0600); err != nil {
		t.Fatal(err)
	}
	plugins := newNativePluginFixture(t, a)
	run := func(phase string, readOnly bool, args ...string) workflowChild {
		t.Helper()
		child := workflowRunEnvironment(t, s, cli, phase, observer.Policy{NoKMS: readOnly, StoreReadOnly: readOnly}, nil, plugins.Environment(t, path), append(args, "--source", path, "--source-format", "json", "--json")...)
		if child.code != 0 {
			t.Logf("bounded AWS release operation result: %.8192s", child.out)
		}
		return child
	}
	workflowResult(t, run("init", false, "init"), "success")
	const account = "123456789012"
	const physical = "arn:aws:secretsmanager:us-east-1:" + account + ":secret:VALUE"
	const key = "aws:" + physical + "-AbCd12"
	pair := workflowReadPair(t, path)
	coordinate := nativePublicationCoordinate(t, hex.EncodeToString(pair.descriptor.DomainID[:]), "ENKV/OUTPUT/AWS-SECRETS-MANAGER/v1", physical)
	output.expect(account, map[string][]byte{key: []byte("hello")})
	nativePublicationSource(t, path, func(source map[string]any) {
		source["entries"] = map[string]any{"VALUE": map[string]any{"confidentiality": "plain", "recipients": []any{}, "source": map[string]any{"kind": "supplied", "value": "hello"}}}
		source["outputs"] = map[string]any{"destinations": map[string]any{"aws": map[string]any{"plugin": "aws-secrets-manager", "settings": map[string]any{"account": account, "region": "us-east-1", "value_type": "string"}}}, "routing": map[string]any{"default": []string{"aws"}}}
	})
	workflowResult(t, run("apply", false, "apply"), "success")
	published := nativePublicationDecode(t, run("apply", false, "publish", "--name", "VALUE"), map[string][]string{coordinate: {"create-empty", "write-value"}}, "success")
	actions := published.Payload.Entries[0].Actions
	if actions[0].Attempt == nil || actions[1].Attempt == nil || actions[0].Evidence == nil || actions[0].Evidence.Locator == nil || *actions[0].Evidence.Locator != key[len("aws:"):]+"?stage=AWSCURRENT" {
		t.Fatal("AWS A publication lacks exact birth and locator")
	}
	birth, write, locator := *actions[0].Attempt, *actions[1].Attempt, *actions[0].Evidence.Locator
	_, head := workflowHead(t, s)
	rows := nativePublicationRows(nativePublicationSelectedParts(t, s))
	effects, requests, objects := output.effectCount(), nativePublicationRemoteRequests(output), s.objectCount()
	nativePublicationSource(t, path, func(source map[string]any) {
		source["outputs"].(map[string]any)["destinations"].(map[string]any)["aws"].(map[string]any)["settings"].(map[string]any)["value_type"] = "text"
	})
	refused := run("noop", true, "apply", "--publish")
	var refusal struct {
		Schema string
		Apply  struct {
			State    string                               `json:"state_result"`
			Effect   string                               `json:"effect_summary"`
			Identity struct{ Schema, Stage, Code string } `json:"request_identity"`
			Commit   bool                                 `json:"commit_may_have_occurred"`
		}
		Publication struct {
			Stage, Reason string
			Result        json.RawMessage
		}
	}
	if refused.code != 2 || json.Unmarshal(refused.out, &refusal) != nil || refusal.Schema != "ApplyPublicationResult/v1" || refusal.Apply.State != "refused" || refusal.Apply.Effect != "effect-no-change" || refusal.Apply.Identity.Schema != "PreAdmissionRequestIdentity/v1" || refusal.Apply.Identity.Stage != "declaration" || refusal.Apply.Identity.Code != "invalid-input" || refusal.Apply.Commit || refusal.Publication.Stage != "unstarted" || refusal.Publication.Reason != "apply-incomplete" || string(refusal.Publication.Result) != "null" {
		t.Fatal("AWS A did not refuse the B-only spelling before publication", refused.code)
	}
	checkUnchanged := func(label string) {
		t.Helper()
		_, after := workflowHead(t, s)
		if !reflect.DeepEqual(head, after) || !reflect.DeepEqual(rows, nativePublicationRows(nativePublicationSelectedParts(t, s))) || effects != output.effectCount() || requests != nativePublicationRemoteRequests(output) || objects != s.objectCount() {
			t.Fatal(label, "changed retained publication facts or caused a remote request")
		}
		output.mu.Lock()
		version, versionExists := output.versions[key][write]
		count := len(output.versions[key])
		output.mu.Unlock()
		if !versionExists || count != 1 || version.field != "SecretString" || string(version.value) != "hello" {
			t.Fatal(label, "changed AWS A's exact value version")
		}
	}
	checkUnchanged("A refusal")
	plugins.builds[0] = b
	nativePublicationCombined(t, run("noop", true, "apply", "--publish"), map[string][]string{coordinate: {""}}, "no-op", "no-op")
	checkUnchanged("B same-record alias")
	afterCLI, err := artifact.ExecutableIdentity(t.Context(), cli)
	if err != nil || beforeCLI != afterCLI {
		t.Fatal("AWS release change replaced the CLI", err)
	}
	t.Logf("AWS B accepted text as the original string record: coordinate=%s birth=%s write=%s locator=%s; unchanged remote effects=%d requests=%d versions=1", coordinate, birth, write, locator, effects, requests)
}
