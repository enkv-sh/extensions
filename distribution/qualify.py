"""Qualify official plugin dependency graphs and frozen-host evidence locally."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def objects(body):
    decoder = json.JSONDecoder()
    result = []
    remaining = body.lstrip()
    while remaining:
        value, end = decoder.raw_decode(remaining)
        result.append(value)
        remaining = remaining[end:].lstrip()
    return result


def validate_approvals(value):
    if set(value) != {"schema", "plugins"} or value["schema"] != 1 or not value["plugins"]:
        raise ValueError("missing or unsupported plugin approvals")
    seen = set()
    for approval in value["plugins"]:
        if set(approval) != {"directory", "module", "modules", "imports"}:
            raise ValueError("invalid plugin approval")
        directory = Path(approval["directory"])
        if directory.is_absolute() or ".." in directory.parts or directory.parts[0] != "plugins":
            raise ValueError("plugin approval directory escapes its owner")
        module = approval["module"]
        if module in seen or not module.startswith("enkv.sh/plugins/"):
            raise ValueError("duplicate or invalid plugin approval")
        seen.add(module)
        if not approval["modules"] or approval["modules"].get(module) != "":
            raise ValueError("plugin approval omits its main module")
        if not isinstance(approval["imports"], list) or approval["imports"] != sorted(set(approval["imports"])):
            raise ValueError("ambiguous direct import approval")
        for name, version in approval["modules"].items():
            if not isinstance(name, str) or not isinstance(version, str) or name != module and not version.startswith("v"):
                raise ValueError("dependency approval needs an exact version")
    return value["plugins"]


def read_approvals(path):
    return validate_approvals(json.loads(path.read_text()))


def check_graph(approval, rows, local_sources=None):
    actual = {}
    for row in rows:
        name = row["Path"]
        if name in actual:
            raise ValueError("duplicate dependency " + name)
        actual[name] = row.get("Version", "")
        replacement = row.get("Replace")
        if replacement:
            expected = (local_sources or {}).get(name)
            if not expected or replacement.get("Version") or Path(replacement["Path"]).resolve() != expected:
                raise ValueError("unapproved dependency replacement " + name)
        if row.get("Main", False) != (name == approval["module"]):
            raise ValueError("dependency main identity differs " + name)
    if actual != approval["modules"]:
        raise ValueError("resolved dependency graph differs for " + approval["module"])


def check_packages(approval, packages):
    standard = {row["ImportPath"] for row in packages if row.get("Standard")}
    module = approval["module"]
    for package in packages:
        if package.get("Standard"):
            continue
        name = package["ImportPath"]
        owned = name == module or name.startswith(module + "/")
        if not any(name == owner or name.startswith(owner + "/") for owner in approval["modules"]):
            raise ValueError("unapproved compiled dependency " + name)
        if name.startswith("enkv.sh/") and not (name.startswith("enkv.sh/sdk/") or owned):
            raise ValueError("private implementation reached plugin " + name)
        if owned:
            for imported in package.get("Imports", []):
                if imported in standard or imported == module or imported.startswith(module + "/"):
                    continue
                if imported not in approval["imports"]:
                    raise ValueError("unapproved direct plugin import " + imported)


def check_test_results(inventory, events):
    expected = set()
    for row in inventory:
        name = row.get("Output", "").strip()
        if row.get("Action") == "output" and re.fullmatch(r"(?:Test|Example|Fuzz)\S*", name):
            expected.add((row["Package"], name))
    if not expected:
        raise ValueError("official plugin test inventory is empty")
    terminal = {}
    for row in events:
        if not row.get("Test") or row.get("Action") not in ("pass", "fail", "skip"):
            continue
        key = row["Package"], row["Test"]
        if key in terminal:
            raise ValueError("official plugin test has duplicate terminal evidence")
        terminal[key] = row["Action"]
    if any(terminal.get(key) != "pass" for key in expected) or any(outcome != "pass" for outcome in terminal.values()):
        raise ValueError("official plugin tests lack complete terminal success")
    return [{"package": package, "test": name, "outcome": outcome}
            for (package, name), outcome in sorted(terminal.items())]


def environment():
    return dict(os.environ, GOWORK="off", GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local", GOENV="off", GOFLAGS="")


def run(arguments, directory, env, timeout=300):
    return subprocess.run(arguments, cwd=directory, env=env, text=True,
                          capture_output=True, check=True, timeout=timeout).stdout


def local_modfile(root, approval, directory, env):
    owner = root / approval["directory"]
    modfile = directory / "input.mod"
    shutil.copyfile(owner / "go.mod", modfile)
    if (owner / "go.sum").is_file():
        shutil.copyfile(owner / "go.sum", modfile.with_suffix(".sum"))
    inventory = json.loads((root / "distribution/modules.json").read_text())
    locations = {
        row["module"]: (root.parent / row["repository"] / row["directory"]).resolve()
        for row in inventory["modules"]
        if row["repository"] == "enkv-extensions"
    }
    local = {}
    for name, version in approval["modules"].items():
        if name == approval["module"] or not name.startswith("enkv.sh/"):
            continue
        location = locations.get(name)
        if not location or not (location / "go.mod").is_file():
            raise ValueError("approved local dependency is unavailable " + name)
        run(["go", "mod", "edit", "-modfile=" + str(modfile),
             "-replace=" + name + "@" + version + "=" + str(location)], owner, env)
        local[name] = location
    return owner, modfile, local


def qualify_plugins(root, approvals, test):
    env = environment()
    result = []
    with tempfile.TemporaryDirectory(prefix="enkv-plugin-qualification-") as temporary:
        for index, approval in enumerate(approvals):
            directory = Path(temporary) / str(index)
            directory.mkdir()
            owner, modfile, local = local_modfile(root, approval, directory, env)
            flags = ["-mod=readonly", "-modfile=" + str(modfile)]
            rows = objects(run(["go", "list", *flags, "-m", "-json", "all"], owner, env))
            check_graph(approval, rows, local)
            packages = objects(run(["go", "list", *flags, "-deps", "-json", "./..."], owner, env))
            check_packages(approval, packages)
            test_results = []
            if test:
                inventory = objects(run(["go", "test", *flags, "-list", ".", "-json", "./..."], owner, env, timeout=600))
                body = run(["go", "test", *flags, "-count=1", "-json", "./..."], owner, env, timeout=600)
                try:
                    test_results = check_test_results(inventory, objects(body))
                except ValueError:
                    sys.stderr.write(body)
                    raise
            result.append({"module": approval["module"], "resolved_modules": len(rows),
                           "compiled_packages": len(packages), "tests": "passed" if test else "not-selected",
                           "test_results": test_results})
    return result


def build_plugins(root, approvals, output):
    output.mkdir(parents=True, exist_ok=False)
    env = environment()
    tool = output / "enkv-plugin-build"
    run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", str(tool),
         "./cmd/enkv-plugin-build"], root / "sdk/artifact", env)
    inventory = json.loads((root / "distribution/modules.json").read_text())
    locations = {row["module"]: root / row["directory"] for row in inventory["modules"]
                 if row["repository"] == "enkv-extensions"}
    release = json.loads((root / "distribution/release.json").read_text())
    results = []
    for approval in approvals:
        workspace = output / (Path(approval["directory"]).name + ".work")
        owners = {name: locations[name] for name in approval["modules"] if name.startswith("enkv.sh/")}
        content = "go 1.27.0\n\nuse (\n" + "".join("\t" + str(path) + "\n" for path in owners.values()) + ")\n\nreplace (\n"
        content += "".join("\t" + name + " " + version + " => " + str(owners[name]) + "\n"
                           for name, version in approval["modules"].items() if name in owners and version)
        workspace.write_text(content + ")\n")
        selected = [row for row in release["plugins"] if row["directory"] == approval["directory"]]
        if not selected:
            raise ValueError("approved plugin has no release command " + approval["module"])
        for row in selected:
            destination = output / row["name"]
            owner = root / approval["directory"]
            marker = json.loads(run([str(tool), "-directory", str(owner), "-descriptor", str(owner / row["descriptor"]),
                                     "-command", row["command"], "-workspace", str(workspace),
                                     "-output", str(destination)], owner, env, timeout=600))
            verified = json.loads(run([str(tool), "-verify", str(destination)], owner, env))
            if marker != json.loads((destination / "build.json").read_text()) or verified["name"] != row["name"]:
                raise ValueError("built plugin failed exact immutable verification " + row["name"])
            results.append({"name": row["name"], "selection": marker, "executable": verified["executable"]})
    return results


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def check_prepare_result(result, expected_artifacts=None):
    dependencies = result.get("dependencies", {})
    if (
        result.get("schema") != "enkv/prepare-result/v2"
        or result.get("outcome") != "complete"
        or dependencies.get("assessment") != "complete"
        or dependencies.get("minimum_administrative_ready") is not True
        or dependencies.get("all_declared_ready") is not True
    ):
        raise ValueError("frozen CLI preparation lacks complete readiness")
    if expected_artifacts:
        selected = {}
        for installation in dependencies.get("installations", []):
            name = installation.get("name")
            if name in selected:
                raise ValueError("frozen CLI preparation repeats an installation")
            if installation.get("status") == "verified":
                selected[name] = installation.get("artifact")
        if any(selected.get(name) != identity for name, identity in expected_artifacts.items()):
            raise ValueError("frozen CLI preparation selected a different plugin build")


def frozen_prepare(cli, expected, source, home, builds):
    before = digest(cli)
    if before != expected:
        raise ValueError("frozen CLI digest differs")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
           "XDG_CONFIG_HOME": str(home / "config"), "XDG_CACHE_HOME": str(home / "cache")}
    command = [str(cli), "prepare", "--source", str(source), "--json"]
    if sys.platform == "darwin":
        command = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", *command]
    elif sys.platform.startswith("linux") and shutil.which("unshare"):
        command = ["unshare", "--user", "--map-current-user", "--net", "--", *command]
    else:
        raise ValueError("offline preparation requires a native network isolation command")
    source_before = digest(source)
    expected_artifacts = {row["name"]: row["selection"]["artifact"] for row in builds}
    if not expected_artifacts or len(expected_artifacts) != len(builds):
        raise ValueError("frozen CLI preparation requires exact qualified plugin builds")
    results = []
    for _ in range(2):
        result = json.loads(run(command, source.parent, env))
        check_prepare_result(result, expected_artifacts)
        results.append(result)
    if digest(cli) != before:
        raise ValueError("frozen CLI changed during prepare")
    if digest(source) != source_before:
        raise ValueError("passive preparation changed the selected source")
    return {"scope": "released-cli-installation-and-passive-preparation", "cli_sha256": before,
            "source_sha256": source_before, "rounds": results}


def candidate_lifecycle(root, core, output):
    tests = ["TestPublicNativeUnknownPluginsGeneratePublishAndRenderWithUnchangedCLI",
             "TestFrozenCLIOutputSettingsAcrossCompatibleBuilds",
             "TestFrozenCLIOutputContinuityAfterUnknownCreate",
             "TestFrozenCLIActualAWSPluginAliasAcrossBuilds"]
    env = environment()
    output.mkdir(parents=True, exist_ok=False)
    protected = output / "protected"
    protected.mkdir(mode=0o700)
    env["ENKV_TEST_PROTECTED_FIXTURES"] = str(protected)
    modfile = output / "candidate.mod"
    overlay = output / "admissions.json"
    replacements = {}
    for source, target in (
        ("tests/generatorhost/environment.go", "compositions/generatorhost/zz_test_environment.go"),
        ("tests/crypto/admission.go", "crypto/zz_test_admission.go"),
        ("tests/gcp/admission.go", "providers/gcp/zz_test_admission.go"),
        ("tests/gcpcredentials/admission.go", "providers/gcp/credentials/zz_test_admission.go"),
        ("tests/full/admission.go", "compositions/full/zz_test_admission.go"),
    ):
        if (core / target).exists() or not (core / source).is_file():
            raise ValueError("candidate test admission source is unavailable or would replace production source")
        replacements[str(core / target)] = str(core / source)
    native_table = root / "distribution/qualification/nativeprocess/module_sources_generated_test.go"
    native_target = core / "compositions/full/testsupport/nativeprocess/module_sources_generated_test.go"
    if native_target.exists() or not native_table.is_file():
        raise ValueError("candidate generated module inventory is unavailable or would replace Core source")
    replacements[str(native_target)] = str(native_table)
    aws_source = root / "distribution/qualification/nativeprocess/aws_plugin_release_test.go"
    aws_target = core / "compositions/full/testsupport/nativeprocess/zz_extensions_aws_plugin_release_test.go"
    if aws_target.exists() or not aws_source.is_file():
        raise ValueError("AWS release rehearsal is unavailable or would replace Core source")
    replacements[str(aws_target)] = str(aws_source)
    overlay.write_text(json.dumps({"Replace": replacements}, indent=2) + "\n")
    run(["go", "run", str(core / "tests/scripts/bootstrap.go"), "modfile", str(core),
         str(core / "compositions/full"), str(root / "distribution/qualification/testmodules/full.mod"), str(overlay), str(modfile)], core, env)
    approval = json.loads((root / "distribution/qualification/testmodules/full.json").read_text())
    expected = {approval["module"]: ""}
    for row in approval["dependencies"]:
        if not row["path"] or not row["version"] or row["path"] in expected:
            raise ValueError("integration approval has an empty or repeated dependency")
        expected[row["path"]] = row["version"]
    inventory = json.loads((root / "distribution/modules.json").read_text())
    local = {row["module"]: ((core if row["repository"] == "enkv-core" else root) / row["directory"]).resolve()
             for row in inventory["modules"]}
    graph = objects(run(["go", "list", "-mod=readonly", "-modfile=" + str(modfile), "-m", "-json", "all"],
                        core / "compositions/full", env))
    for row in graph:
        if row.get("Replace"):
            row["Replace"]["Path"] = row["Replace"]["Dir"]
    check_graph({"module": approval["module"], "modules": expected}, graph, local)
    command = ["go", "test", "-mod=readonly", "-modfile=" + str(modfile), "-overlay=" + str(overlay), "-count=1", "-json",
               "-run", "^(" + "|".join(tests) + ")$", "./testsupport/nativeprocess"]
    with (output / "test.jsonl").open("w") as stdout, (output / "stderr.log").open("w") as stderr:
        process = subprocess.run(command, cwd=core / "compositions/full", env=env,
                                 text=True, stdout=stdout, stderr=stderr, timeout=1200)
    events = objects((output / "test.jsonl").read_text())
    try:
        check_test_results([{"Action": "output", "Package": "enkv.sh/compositions/full/testsupport/nativeprocess",
                             "Output": test + "\n"} for test in tests], events)
    except ValueError as error:
        raise ValueError("candidate lifecycle lacks complete success, retained at " + str(output)) from error
    terminal = {row["Test"]: row["Action"] for row in events
                if row.get("Test") in tests and row.get("Action") in ("pass", "fail", "skip")}
    if process.returncode or terminal != dict.fromkeys(tests, "pass"):
        raise ValueError("candidate lifecycle lacks complete success, retained at " + str(output))
    hashes = {}
    for row in events:
        if row.get("Test") not in tests:
            continue
        match = re.search(r"(?:frozen CLI sha256|unchanged CLI executable)=([0-9a-f]{64})", row.get("Output", ""))
        if match:
            previous = hashes.setdefault(row["Test"], match.group(1))
            if previous != match.group(1):
                raise ValueError("candidate test reports different CLI identities")
    if set(hashes) != set(tests):
        raise ValueError("candidate lifecycle omits an immutable CLI identity")
    if len(set(hashes.values())) != 1:
        raise ValueError("candidate lifecycle used different CLI executables across scenarios")
    return {"scope": "instrumented-candidate-lifecycle", "tests": terminal,
            "cli_sha256": hashes, "results_sha256": digest(output / "test.jsonl"),
            "integration_approval_sha256": digest(root / "distribution/qualification/testmodules/full.json"),
            "evidence": str(output)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--plugin", action="append", help="select an approved module by its exact module path")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--cli-sha256")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--home", type=Path)
    parser.add_argument("--build-output", type=Path)
    parser.add_argument("--candidate-core", type=Path)
    parser.add_argument("--candidate-output", type=Path)
    args = parser.parse_args()
    frozen = any((args.cli, args.cli_sha256, args.source, args.home))
    if frozen and not all((args.cli, args.cli_sha256, args.source, args.home, args.build_output)):
        parser.error("frozen prepare needs --cli, --cli-sha256, --source, --home and --build-output")
    root = args.root.resolve()
    approvals = read_approvals(root / "distribution/qualification.json")
    if args.plugin:
        names = set(args.plugin)
        approvals = [row for row in approvals if row["module"] in names]
        if {row["module"] for row in approvals} != names:
            parser.error("selected plugin has no approval")
    result = {"plugins": qualify_plugins(root, approvals, args.test)}
    if args.build_output:
        result["builds"] = build_plugins(root, approvals, args.build_output.resolve())
    if args.candidate_core or args.candidate_output:
        if not args.candidate_core or not args.candidate_output:
            parser.error("candidate lifecycle needs --candidate-core and --candidate-output")
        result["candidate"] = candidate_lifecycle(root, args.candidate_core.resolve(), args.candidate_output.resolve())
    if frozen:
        result["frozen_host"] = frozen_prepare(args.cli.resolve(), args.cli_sha256,
                                               args.source.resolve(), args.home.resolve(), result["builds"])
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.stderr.write(error.stdout or "")
        sys.stderr.write(error.stderr or "")
        raise SystemExit(error.returncode)
