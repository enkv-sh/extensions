# Official plugin qualification

Extensions owns the approved dependency graphs and native build checks for
official output, generator and manifest plugins. `qualification.json` records
the complete resolved graphs, including uncompiled dependencies, and permitted
direct imports. A dependency change requires review of the complete new graph.
Missing, substituted, duplicate and unapproved dependencies fail qualification.

Run the local checks with cached external modules and the sibling source layout.

```sh
python3 -m unittest distribution/test_qualification.py
python3 distribution/qualify.py --test --build-output /absolute/new-artifact-directory
```

The command tests all seven official module owners, builds all nine executable
variants and verifies their immutable build selections with `enkv-plugin-build`.
An existing output directory refuses construction. `--plugin` selects an exact
approved module when a focused check is required. All Go commands disable module
proxy and checksum-service access. Missing cached dependencies fail the command.

The source in `qualification/runner` preserves the existing official pin,
descriptor, detached-build and dependency-failure tests. The Core test bootstrap
includes this source owner in its test overlay. Core source classification,
custody checks and failure records identify the exact Extensions source file.
Official implementation and dependency changes update this repository.
Core production module requirements retain its own host closure. Test fixture
dependencies live in test modfiles.

## Candidate lifecycle

The candidate fixture uses controlled local Store/KMS transports. Run its three
required scenarios from this repository.

```sh
python3 distribution/qualify.py \
  --candidate-core /absolute/enkv-core \
  --candidate-output /absolute/new-candidate-evidence-directory
```

All three selected tests must return a terminal pass. Missing tests, skipped tests and
failed child results fail qualification. The evidence directory retains JSON
test events and diagnostics. The scenarios record a fixed CLI executable while
independent plugin builds change. They cover acknowledged and unpublished work,
equivalent settings, a write-setting change, consumer parameters and retained
generator work. This result qualifies the captured instrumented candidate.

## Released CLI preparation

Use an authenticated released executable, its independently verified SHA-256,
synthetic source files and a separate home with its local plugin installations.

```sh
python3 distribution/qualify.py \
  --cli /absolute/released/enkv \
  --cli-sha256 VERIFIED_EXECUTABLE_SHA256 \
  --source /absolute/synthetic/enkv.yaml \
  --home /absolute/isolated-home \
  --build-output /absolute/new-artifact-directory
```

The synthetic source selects the build directories produced by this command.
Two passive `prepare` rounds must report complete dependency assessment, both
readiness results and the exact newly qualified artifact IDs. A previous build
cannot satisfy the check. The executable and source file keep their exact hashes.
Provider credentials are absent from the command environment. The native OS
denies network access during preparation. macOS uses `sandbox-exec`. Linux uses
an unprivileged user/network namespace through `unshare`. An unavailable
isolation facility or missing local installation fails this check.

This result qualifies installation and passive preparation against the captured
released executable. The candidate lifecycle and released preparation have
separate scope fields in their evidence. Release publication retains the normal
owner-operated signature, native-platform and live-provider gates.

## Integration dependency ownership

`qualification/testmodules` owns the hermetic, full-composition and two selected
live integration graphs. These fixtures deliberately import real plugin code.
Each graph has an ordinary Go modfile, its public checksums and an adjacent JSON
approval for every resolved module, including uncompiled metadata. The runner
selects these inputs without changing Core source requirements. A missing, extra,
replaced or changed dependency fails the exact graph check. Core production
requirements and production dependency checks remain separate.

An official private dependency change can require updates to these Extensions
integration inputs and plugin approvals. It requires no Core module or sum edit.
The ordinary Core test manifests have no official plugin requirements. Small
synthetic source fixtures use those ordinary graphs; their graph cannot resolve
real plugin imports when a required integration manifest is absent.

Live integration builds also select `enkv_aws` or `enkv_gcp` in test-support code.
The disabled provider has no parser, verifier or configuration constructor. The
selected graph must exclude its sibling provider from both resolved module
metadata and compiled imports. The source and module checks retain this rule.

## Source inventory ownership

`distribution/modules.json` owns the public module inventory. Run
`GOPROXY=off GOSUMDB=off go run distribution/generate.go` after changing it.
The generator writes the runner, failure-record and native-test source tables
under `qualification/runner`, `qualification/records` and
`qualification/nativeprocess`. Their expected-module tests also live here.
Adding a private first-party module changes these Extensions inputs; it does not
write generated tables or expected module lists into Core.

The Core bootstrap maps these registered source pools to exact virtual test
paths. Failure records keep the original Extensions source identity. The
supervisor binds the exact runner table through the single registered inventory
alias. After an inventory change, run `../enkv-core/tests/scripts/setup-supervisor`
from this directory's repository root to refresh that binding before normal
Core tests. Missing source files, duplicate virtual targets and changed source
bindings fail preparation.

`TestModuleDistributionAddsPrivateModuleWithoutCoreChanges` adds a private
module in a copied source kit, regenerates the tables and checks that every
copied Core file retains its exact bytes. It also rejects a declared module
name that does not match the inventory. Dependency qualification independently
checks the resolved module graph, source directories and compiled imports.
