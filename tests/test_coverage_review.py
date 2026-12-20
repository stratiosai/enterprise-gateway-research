from datetime import timedelta
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from coverage_review import review
from scenario import checkpoint_once, digest, utc


class CoverageReviewTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.now = utc()
        self.scope = {"tenant_id": str(uuid4()), "scope": "approved-pilot", "lane": "lab"}
        self.paths = [
            {"path": "studio", "client_class": "browser", "route": "apim", "owner": "agent-team",
             "required": ["discovery", "enforcement", "telemetry", "correlation"],
             "sources": {"discovery": ["registry"], "enforcement": ["apim"], "telemetry": ["purview"],
                         "correlation": ["purview", "apim"]}},
            {"path": "daemon", "client_class": "app-only", "route": "apim", "owner": "identity-team",
             "required": ["enrollment"], "sources": {"enrollment": ["directory"]}},
            {"path": "mac-bridge", "client_class": "managed-desktop", "route": "apim", "owner": "device-team",
             "required": ["telemetry"], "sources": {"telemetry": ["defender-endpoint"]}},
            {"path": "unmanaged", "client_class": "unsupported-agent", "route": "outside-controlled-route",
             "owner": "security-team", "excluded": "Client-controlled vendor path",
             "alternative_source": "application", "residual_gap": "No native client tool telemetry"},
        ]
        self.binding = self.scope | {"paths": self.paths, "freshness_hours": 24}
        self.request = str(uuid4())

    def artifact(self, name):
        file = self.root / (name + ".json")
        if not file.exists():
            checkpoint_once(file, {"fixture": name})
        return {"artifact": file.name, "sha256": digest(file)}

    def observation(self, path, dimension, source, **details):
        base = self.scope | {"path": path, "dimension": dimension, "state": "observed", "source": source,
                             "observed_utc": self.now.isoformat()}
        return base | self.artifact(f"{path}-{dimension}") | details

    def test_discovery_leaves_studio_runtime_dimensions_open(self):
        report = review(self.binding, [self.observation("studio", "discovery", "registry")], self.root, self.now)
        studio = report["paths"]["studio"]
        self.assertEqual(studio["status"], "evidence_open")
        self.assertEqual(studio["dimensions"]["discovery"]["state"], "observed")
        self.assertEqual(studio["dimensions"]["enforcement"]["state"], "unknown")
        self.assertEqual(report["paths"]["unmanaged"]["alternative_source"], "application")
        self.assertEqual(report["approved_path_count"], 4)

    def test_full_studio_evidence_does_not_cover_other_client_paths(self):
        refs = {"native_key": self.request}
        evidence = [
            self.observation("studio", "discovery", "registry"),
            self.observation("studio", "telemetry", "purview", **refs),
            self.observation("studio", "enforcement", "apim",
                             allowed=refs | {"decision": "allow", "backend_executions": 1},
                             denied={"native_key": str(uuid4()), "decision": "deny", "backend_executions": 0}),
            self.observation("studio", "correlation", "purview",
                             left=self.artifact("audit") | refs | {"source": "purview"},
                             right=self.artifact("gateway") | refs | {"source": "apim"}),
        ]
        report = review(self.binding, evidence, self.root, self.now)
        self.assertEqual(report["path_status_counts"],
                         {"all_required_dimensions_observed": 1, "evidence_open": 2, "excluded": 1})
        evidence[-1]["right"]["native_key"] = str(uuid4())
        with self.assertRaisesRegex(ValueError, "same full native reference"):
            review(self.binding, evidence, self.root, self.now)

    def test_stale_denied_and_excluded_stay_distinct(self):
        stale = self.observation("studio", "telemetry", "purview", native_key=self.request,
                                 observed_utc=(self.now - timedelta(days=2)).isoformat())
        denied = self.observation("daemon", "enrollment", "directory",
                                  state="permission-denied", reason="role schedule scope not authorized")
        report = review(self.binding, [stale, denied], self.root, self.now)
        self.assertEqual(report["paths"]["studio"]["dimensions"]["telemetry"]["state"], "stale")
        self.assertEqual(report["paths"]["daemon"]["dimensions"]["enrollment"]["state"], "permission-denied")
        self.assertEqual(report["paths"]["unmanaged"]["status"], "excluded")

    def test_scope_and_source_alias_reuse_fail(self):
        evidence = [
            self.observation("studio", "telemetry", "purview", native_key=self.request),
            self.observation("mac-bridge", "telemetry", "defender-endpoint", native_key=self.request),
        ]
        with self.assertRaisesRegex(ValueError, "reused"):
            review(self.binding, evidence, self.root, self.now)
        evidence[-1]["lane"] = "corporate"
        with self.assertRaisesRegex(ValueError, "outside the approved"):
            review(self.binding, evidence, self.root, self.now)

    def test_hash_mismatch_and_missing_denominator_class_fail(self):
        row = self.observation("studio", "discovery", "registry")
        (self.root / row["artifact"]).write_text('{"changed":true}')
        with self.assertRaisesRegex(ValueError, "differs"):
            review(self.binding, [row], self.root, self.now)
        with self.assertRaisesRegex(ValueError, "all four client classes"):
            review(self.binding | {"paths": self.paths[:-1]}, [], self.root, self.now)

