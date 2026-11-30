import copy
import importlib.util
import json
from pathlib import Path
import unittest


SOURCE = Path(__file__).with_name("qualify.py")
spec = importlib.util.spec_from_file_location("qualification", SOURCE)
qualification = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualification)


class ApprovedGraphTests(unittest.TestCase):
    def setUp(self):
        self.approvals = qualification.read_approvals(
            Path(__file__).with_name("qualification.json")
        )

    def test_all_official_families_require_complete_exact_approvals(self):
        for approval in self.approvals:
            with self.subTest(module=approval["module"]):
                rows = [
                    {"Path": name, "Version": version, "Main": name == approval["module"]}
                    for name, version in approval["modules"].items()
                ]
                qualification.check_graph(approval, rows)
                for damage in ("missing", "duplicate", "version", "unknown", "replacement"):
                    changed = copy.deepcopy(rows)
                    if damage == "missing":
                        changed.pop()
                    elif damage == "duplicate":
                        changed.append(changed[-1])
                    elif damage == "version":
                        changed[-1]["Version"] = "v999.0.0"
                    elif damage == "unknown":
                        changed[-1]["Path"] = "example.invalid/unreviewed"
                    else:
                        changed[-1]["Replace"] = {"Path": "../substitute"}
                    with self.subTest(damage=damage), self.assertRaises(ValueError):
                        qualification.check_graph(approval, changed)

    def test_an_implementation_dependency_update_changes_only_its_approval(self):
        approval = copy.deepcopy(self.approvals[0])
        external = next(name for name in approval["modules"] if not name.startswith("enkv.sh/"))
        rows = [
            {"Path": name, "Version": "v99.0.0" if name == external else version,
             "Main": name == approval["module"]}
            for name, version in approval["modules"].items()
        ]
        with self.assertRaises(ValueError):
            qualification.check_graph(approval, rows)
        approval["modules"][external] = "v99.0.0"
        qualification.check_graph(approval, rows)

    def test_missing_or_ambiguous_approval_refuses(self):
        for value in ({"schema": 1, "plugins": []}, {"schema": 2, "plugins": []}):
            with self.assertRaises(ValueError):
                qualification.validate_approvals(value)
        duplicate = {"schema": 1, "plugins": [self.approvals[0], self.approvals[0]]}
        with self.assertRaises(ValueError):
            qualification.validate_approvals(duplicate)

    def test_direct_client_import_needs_its_own_approval(self):
        approval = self.approvals[1]
        module = approval["module"]
        packages = [{"ImportPath": module, "Imports": ["google.golang.org/api/storage/v1"]},
                    {"ImportPath": "google.golang.org/api/storage/v1"}]
        with self.assertRaises(ValueError):
            qualification.check_packages(approval, packages)
        sibling = copy.deepcopy(approval)
        path = sibling["module"] + "-sibling"
        sibling["modules"][path] = "v1.0.0"
        with self.assertRaises(ValueError):
            qualification.check_packages(sibling, [{"ImportPath": path}])

    def test_frozen_preparation_requires_both_readiness_results(self):
        result = {"schema": "enkv/prepare-result/v2", "outcome": "complete",
                  "dependencies": {"assessment": "complete", "minimum_administrative_ready": True,
                                   "all_declared_ready": True}}
        qualification.check_prepare_result(result)
        result["dependencies"]["installations"] = [
            {"name": "fixture", "artifact": "selected-build", "status": "verified"}
        ]
        qualification.check_prepare_result(result, {"fixture": "selected-build"})
        with self.assertRaises(ValueError):
            qualification.check_prepare_result(result, {"fixture": "previous-build"})
        for name in ("assessment", "minimum_administrative_ready", "all_declared_ready"):
            changed = copy.deepcopy(result)
            changed["dependencies"].pop(name)
            with self.subTest(field=name), self.assertRaises(ValueError):
                qualification.check_prepare_result(changed)
        with self.assertRaises(ValueError):
            qualification.check_prepare_result({})

    def test_test_evidence_requires_exact_inventory_and_terminal_success(self):
        inventory = [{"Package": "fixture/profile", "Action": "output", "Output": "TestWrite\n"}]
        passed = [{"Package": "fixture/profile", "Test": "TestWrite", "Action": "pass"}]
        qualification.check_test_results(inventory, passed)
        for events in ([], passed + passed,
                       [{"Package": "fixture/profile", "Test": "TestWrite", "Action": "skip"}],
                       [{"Package": "fixture/profile", "Test": "TestWrite", "Action": "fail"}],
                       [{"Package": "fixture/other", "Test": "TestWrite", "Action": "pass"}]):
            with self.assertRaises(ValueError):
                qualification.check_test_results(inventory, events)
        with self.assertRaises(ValueError):
            qualification.check_test_results([], passed)


if __name__ == "__main__":
    unittest.main()
