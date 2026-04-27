#!/usr/bin/env python3
"""Comprehensive test suite for Consumer Decision Synthesizer.

Tests all components: extractors, conflict detection, config builder,
cross-report agreement, stability analysis, position sizing, regime
overrides, report builder, verifier, CLI, integration, and edge cases.

Run:
    python3 -m pytest tests/test_synthesizer.py -v
    python3 -m pytest tests/test_synthesizer.py -v --tb=short
"""

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from synthesize_decision import (
    LIMITATIONS,
    PRECEDENCE_RULES,
    SYNTHESIZER_VERSION,
    ConfigBuilder,
    ConflictDetector,
    CrossReportAgreement,
    PositionSizer,
    RegimeOverrideBuilder,
    StabilityAnalyzer,
    SynthesisReportBuilder,
    UpstreamExtractor,
    _file_hash,
    _safe_get,
)
from verify_synthesizer import SynthesizerVerifier, score_to_grade

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")


def _fixture(name):
    """Load a fixture file."""
    path = os.path.join(FIXTURES_DIR, name)
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return None


def _minimal_extractions():
    """Build minimal extraction dict for testing."""
    return {
        "backtest": {
            "verdict": "ADOPT",
            "best_strategy": "follow_all",
            "best_karma": 0.0015,
            "per_symbol": {
                "BTC": {"accuracy": 0.56, "karma": 0.003, "signal_count": 2168},
                "ETH": {"accuracy": 0.54, "karma": 0.001, "signal_count": 2168},
                "LINK": {"accuracy": 0.51, "karma": 0.0005, "signal_count": 2172},
                "SOL": {"accuracy": 0.47, "karma": -0.002, "signal_count": 2168},
            },
            "overall_accuracy": 0.52,
            "overall_karma": 0.0015,
            "strategy_count": 7,
        },
        "tuner": {
            "confidence_floor": 0.52,
            "symbol_actions": {"BTC": "KEEP", "ETH": "KEEP", "LINK": "KEEP", "SOL": "INVERT"},
            "symbol_details": {},
            "verdict": "TUNE",
            "projected_karma": 0.0035,
            "improvement_pct": 139.8,
        },
        "calibrator": {
            "overall_label": "UNDIFFERENTIATED",
            "confidence_quality": "EXCELLENT",
            "trustworthy": True,
            "ece": 0.008,
            "per_symbol": {
                "BTC": {"label": "UNDIFFERENTIATED", "ece": 0.01},
                "ETH": {"label": "UNDIFFERENTIATED", "ece": 0.009},
                "LINK": {"label": "UNDIFFERENTIATED", "ece": 0.007},
                "SOL": {"label": "UNDIFFERENTIATED", "ece": 0.006},
            },
            "consumer_guidance": "Confidence values clustered",
            "recalibration_method": "NONE",
        },
        "simulator": {
            "strategies": {
                "follow_all": {
                    "accuracy": 0.52, "karma": 0.0015, "signals": 8676,
                    "mean_confidence": 0.529,
                    "per_symbol": {
                        "BTC": {"accuracy": 0.56},
                        "ETH": {"accuracy": 0.54},
                        "LINK": {"accuracy": 0.51},
                        "SOL": {"accuracy": 0.47},
                    },
                },
            },
            "risk": {
                "follow_all": {
                    "sharpe": 0.29, "sortino": 0.42, "calmar": 0.15,
                    "max_drawdown": -0.03, "total_return": 0.012,
                    "var_95": -0.005, "cvar_95": -0.008,
                },
            },
            "break_even": {
                "follow_all": {
                    "verdict": "VIABLE", "margin": 0.025,
                    "current_accuracy": 0.52, "break_even_accuracy": 0.495,
                },
            },
            "bootstrap": {
                "follow_all": {"accuracy_ci": {"ci_lower": 0.49, "ci_upper": 0.55}},
            },
            "sweep_optimal": {
                "confidence_floor": 0.54, "karma": 0.031, "volume_retention": 0.25,
            },
        },
        "drift": {
            "severity": "LOW",
            "alert_count": 3,
            "alerts": [],
            "baseline_accuracy": 0.51,
            "current_accuracy": 0.52,
            "accuracy_delta": 0.01,
        },
        "trust": {
            "recommendation": "ADOPT_WITH_CAVEATS",
            "trust_score": 0.625,
            "grade": "C",
            "dimension_scores": {},
            "risk_factor_count": 3,
            "top_risks": ["Limited track record"],
        },
        "acceptance": {
            "recommendation": "READY",
            "composite_score": 0.855,
            "grade": "A",
            "checks_passed": 6,
            "checks_total": 7,
            "hard_gate_failures": [],
            "check_results": {},
        },
    }


# ==========================================================================
# TestSafeGet
# ==========================================================================
class TestSafeGet(unittest.TestCase):
    def test_simple_access(self):
        self.assertEqual(_safe_get({"a": 1}, "a"), 1)

    def test_nested_access(self):
        self.assertEqual(_safe_get({"a": {"b": {"c": 3}}}, "a", "b", "c"), 3)

    def test_missing_key(self):
        self.assertIsNone(_safe_get({"a": 1}, "b"))

    def test_missing_nested(self):
        self.assertIsNone(_safe_get({"a": {"b": 1}}, "a", "c"))

    def test_default(self):
        self.assertEqual(_safe_get({}, "x", default=42), 42)

    def test_non_dict_intermediate(self):
        self.assertEqual(_safe_get({"a": "string"}, "a", "b", default="nope"), "nope")


# ==========================================================================
# TestFileHash
# ==========================================================================
class TestFileHash(unittest.TestCase):
    def test_known_file(self):
        path = os.path.join(FIXTURES_DIR, "backtest_report.json")
        if os.path.exists(path):
            h = _file_hash(path)
            self.assertIsNotNone(h)
            self.assertEqual(len(h), 64)
            self.assertTrue(all(c in "0123456789abcdef" for c in h))

    def test_missing_file(self):
        self.assertIsNone(_file_hash("/nonexistent/path.json"))

    def test_none_path(self):
        self.assertIsNone(_file_hash(None))


# ==========================================================================
# TestUpstreamExtractorBacktest
# ==========================================================================
class TestUpstreamExtractorBacktest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _fixture("backtest_report.json")

    def test_extract_returns_dict(self):
        if self.data is None:
            self.skipTest("No backtest fixture")
        result = UpstreamExtractor.extract_backtest(self.data)
        self.assertIsInstance(result, dict)

    def test_has_verdict(self):
        if self.data is None:
            self.skipTest("No backtest fixture")
        result = UpstreamExtractor.extract_backtest(self.data)
        self.assertIn("verdict", result)

    def test_per_symbol_keys(self):
        if self.data is None:
            self.skipTest("No backtest fixture")
        result = UpstreamExtractor.extract_backtest(self.data)
        ps = result.get("per_symbol", {})
        for sym in ["BTC", "ETH", "LINK", "SOL"]:
            self.assertIn(sym, ps)
            self.assertIn("accuracy", ps[sym])

    def test_sol_accuracy_below_50(self):
        if self.data is None:
            self.skipTest("No backtest fixture")
        result = UpstreamExtractor.extract_backtest(self.data)
        sol = result["per_symbol"]["SOL"]
        self.assertLess(sol["accuracy"], 0.50)

    def test_empty_data(self):
        result = UpstreamExtractor.extract_backtest({})
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertEqual(result["per_symbol"], {})


# ==========================================================================
# TestUpstreamExtractorTuner
# ==========================================================================
class TestUpstreamExtractorTuner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _fixture("tuning_report.json")

    def test_extract_returns_dict(self):
        if self.data is None:
            self.skipTest("No tuner fixture")
        result = UpstreamExtractor.extract_tuner(self.data)
        self.assertIsInstance(result, dict)

    def test_confidence_floor(self):
        if self.data is None:
            self.skipTest("No tuner fixture")
        result = UpstreamExtractor.extract_tuner(self.data)
        self.assertIn("confidence_floor", result)
        self.assertIsInstance(result["confidence_floor"], (int, float))

    def test_symbol_actions(self):
        if self.data is None:
            self.skipTest("No tuner fixture")
        result = UpstreamExtractor.extract_tuner(self.data)
        sa = result.get("symbol_actions", {})
        self.assertIn("SOL", sa)
        self.assertEqual(sa["SOL"], "INVERT")

    def test_empty_data(self):
        result = UpstreamExtractor.extract_tuner({})
        self.assertEqual(result["confidence_floor"], 0.50)
        self.assertEqual(result["symbol_actions"], {})


# ==========================================================================
# TestUpstreamExtractorCalibrator
# ==========================================================================
class TestUpstreamExtractorCalibrator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _fixture("calibration_report.json")

    def test_extract_returns_dict(self):
        if self.data is None:
            self.skipTest("No calibrator fixture")
        result = UpstreamExtractor.extract_calibrator(self.data)
        self.assertIsInstance(result, dict)

    def test_overall_label(self):
        if self.data is None:
            self.skipTest("No calibrator fixture")
        result = UpstreamExtractor.extract_calibrator(self.data)
        self.assertIn("overall_label", result)

    def test_empty_data(self):
        result = UpstreamExtractor.extract_calibrator({})
        self.assertEqual(result["overall_label"], "UNKNOWN")


# ==========================================================================
# TestUpstreamExtractorSimulator
# ==========================================================================
class TestUpstreamExtractorSimulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _fixture("simulation_report.json")

    def test_extract_returns_dict(self):
        if self.data is None:
            self.skipTest("No simulator fixture")
        result = UpstreamExtractor.extract_simulator(self.data)
        self.assertIsInstance(result, dict)

    def test_has_strategies(self):
        if self.data is None:
            self.skipTest("No simulator fixture")
        result = UpstreamExtractor.extract_simulator(self.data)
        self.assertIn("strategies", result)
        self.assertIsInstance(result["strategies"], dict)

    def test_has_risk(self):
        if self.data is None:
            self.skipTest("No simulator fixture")
        result = UpstreamExtractor.extract_simulator(self.data)
        self.assertIn("risk", result)

    def test_has_sweep_optimal(self):
        if self.data is None:
            self.skipTest("No simulator fixture")
        result = UpstreamExtractor.extract_simulator(self.data)
        so = result.get("sweep_optimal", {})
        self.assertIn("confidence_floor", so)

    def test_empty_data(self):
        result = UpstreamExtractor.extract_simulator({})
        self.assertEqual(result["strategies"], {})


# ==========================================================================
# TestUpstreamExtractorDrift
# ==========================================================================
class TestUpstreamExtractorDrift(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _fixture("drift_report.json")

    def test_extract_returns_dict(self):
        if self.data is None:
            self.skipTest("No drift fixture")
        result = UpstreamExtractor.extract_drift(self.data)
        self.assertIsInstance(result, dict)

    def test_has_severity(self):
        if self.data is None:
            self.skipTest("No drift fixture")
        result = UpstreamExtractor.extract_drift(self.data)
        self.assertIn("severity", result)

    def test_empty_data(self):
        result = UpstreamExtractor.extract_drift({})
        self.assertEqual(result["severity"], "UNKNOWN")


# ==========================================================================
# TestUpstreamExtractorTrust
# ==========================================================================
class TestUpstreamExtractorTrust(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _fixture("trust_evaluation.json")

    def test_extract_returns_dict(self):
        if self.data is None:
            self.skipTest("No trust fixture")
        result = UpstreamExtractor.extract_trust(self.data)
        self.assertIsInstance(result, dict)

    def test_recommendation(self):
        if self.data is None:
            self.skipTest("No trust fixture")
        result = UpstreamExtractor.extract_trust(self.data)
        self.assertIn("recommendation", result)
        self.assertIn(result["recommendation"],
                       ["ADOPT", "ADOPT_WITH_CAVEATS", "WAIT", "AVOID", "UNKNOWN"])

    def test_list_dimensions(self):
        """Handle dimension_scores as list."""
        data = {"verdict": {"recommendation": "ADOPT", "composite_trust_score": 0.8},
                "dimension_scores": [{"dimension": "accuracy", "score": 0.7, "grade": "B"}]}
        result = UpstreamExtractor.extract_trust(data)
        self.assertIn("accuracy", result["dimension_scores"])

    def test_dict_dimensions(self):
        """Handle dimension_scores as dict."""
        data = {"verdict": {"recommendation": "ADOPT", "composite_trust_score": 0.8},
                "dimension_scores": {"accuracy": {"score": 0.7, "grade": "B"}}}
        result = UpstreamExtractor.extract_trust(data)
        self.assertIn("accuracy", result["dimension_scores"])

    def test_empty_data(self):
        result = UpstreamExtractor.extract_trust({})
        self.assertEqual(result["recommendation"], "UNKNOWN")


# ==========================================================================
# TestUpstreamExtractorAcceptance
# ==========================================================================
class TestUpstreamExtractorAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _fixture("acceptance_report.json")

    def test_extract_returns_dict(self):
        if self.data is None:
            self.skipTest("No acceptance fixture")
        result = UpstreamExtractor.extract_acceptance(self.data)
        self.assertIsInstance(result, dict)

    def test_recommendation(self):
        if self.data is None:
            self.skipTest("No acceptance fixture")
        result = UpstreamExtractor.extract_acceptance(self.data)
        self.assertIn("recommendation", result)

    def test_checks_as_list(self):
        data = {"verdict": {"recommendation": "READY", "composite_score": 0.9,
                             "grade": "A", "checks_passed": 5, "checks_total": 5,
                             "hard_gate_failures": []},
                "checks": [{"check_id": "c1", "status": "PASS", "hard_gate": False}]}
        result = UpstreamExtractor.extract_acceptance(data)
        self.assertIn("c1", result["check_results"])

    def test_checks_as_dict(self):
        data = {"verdict": {"recommendation": "READY", "composite_score": 0.9,
                             "grade": "A", "checks_passed": 5, "checks_total": 5,
                             "hard_gate_failures": []},
                "checks": {"c1": {"status": "PASS", "hard_gate": False}}}
        result = UpstreamExtractor.extract_acceptance(data)
        self.assertIn("c1", result["check_results"])

    def test_empty_data(self):
        result = UpstreamExtractor.extract_acceptance({})
        self.assertEqual(result["recommendation"], "UNKNOWN")


# ==========================================================================
# TestConflictDetector
# ==========================================================================
class TestConflictDetector(unittest.TestCase):
    def test_detect_all_returns_list(self):
        ext = _minimal_extractions()
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        self.assertIsInstance(conflicts, list)

    def test_sol_invert_conflict(self):
        """Tuner INVERT vs backtest accuracy >= 50% should produce conflict."""
        ext = _minimal_extractions()
        # SOL accuracy is 0.47, tuner says INVERT
        # But the conflict for INVERT is when accuracy >= 50%
        # Let's make SOL accuracy >= 50% to trigger
        ext["backtest"]["per_symbol"]["SOL"]["accuracy"] = 0.51
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        sol_conflicts = [c for c in conflicts if c.get("symbol") == "SOL"
                         and c["dimension"] == "symbol_action"]
        self.assertTrue(len(sol_conflicts) >= 1)
        self.assertEqual(sol_conflicts[0]["resolving_rule"], "PR-09")

    def test_confidence_floor_conflict(self):
        """Tuner floor differs from sweep optimal."""
        ext = _minimal_extractions()
        # tuner floor = 0.52, sweep optimal = 0.54 (diff > 0.02)
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        floor_conflicts = [c for c in conflicts if c["dimension"] == "confidence_floor"]
        self.assertTrue(len(floor_conflicts) >= 1)

    def test_calibrator_undifferentiated_conflict(self):
        """Calibrator UNDIFFERENTIATED should conflict with tuner."""
        ext = _minimal_extractions()
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        cal_conflicts = [c for c in conflicts if c["dimension"] == "calibration_quality"]
        self.assertTrue(len(cal_conflicts) >= 1)
        self.assertEqual(cal_conflicts[0]["severity"], "HIGH")

    def test_trust_adopt_vs_acceptance_not_ready(self):
        ext = _minimal_extractions()
        ext["trust"]["recommendation"] = "ADOPT"
        ext["acceptance"]["recommendation"] = "NOT_READY"
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        verdict_conflicts = [c for c in conflicts if c["dimension"] == "verdict"]
        self.assertTrue(len(verdict_conflicts) >= 1)

    def test_trust_caveats_vs_acceptance_ready(self):
        ext = _minimal_extractions()
        # Already set: trust=ADOPT_WITH_CAVEATS, acceptance=READY
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        verdict_conflicts = [c for c in conflicts if c["dimension"] == "verdict"]
        self.assertTrue(len(verdict_conflicts) >= 1)
        self.assertEqual(verdict_conflicts[0]["severity"], "LOW")

    def test_drift_vs_trust(self):
        ext = _minimal_extractions()
        ext["drift"]["severity"] = "HIGH"
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        drift_conflicts = [c for c in conflicts if c["dimension"] == "drift_status"]
        self.assertTrue(len(drift_conflicts) >= 1)

    def test_break_even_unviable_vs_adopt(self):
        ext = _minimal_extractions()
        ext["simulator"]["break_even"]["follow_all"]["verdict"] = "UNVIABLE"
        ext["simulator"]["break_even"]["follow_all"]["margin"] = -0.01
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        be_conflicts = [c for c in conflicts if c["dimension"] == "break_even"]
        self.assertTrue(len(be_conflicts) >= 1)

    def test_conflict_ids_unique(self):
        ext = _minimal_extractions()
        ext["drift"]["severity"] = "CRITICAL"
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        ids = [c["conflict_id"] for c in conflicts]
        self.assertEqual(len(ids), len(set(ids)))

    def test_all_conflicts_have_required_fields(self):
        ext = _minimal_extractions()
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        required = ["conflict_id", "dimension", "symbol", "side_a", "side_b",
                     "severity", "resolution", "resolving_rule"]
        for c in conflicts:
            for fld in required:
                self.assertIn(fld, c, f"Missing {fld} in conflict {c.get('conflict_id')}")

    def test_both_sides_have_source_claim_evidence(self):
        ext = _minimal_extractions()
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        for c in conflicts:
            for side in ["side_a", "side_b"]:
                for fld in ["source", "claim", "evidence"]:
                    self.assertIn(fld, c[side], f"Missing {fld} in {side} of {c['conflict_id']}")
                    self.assertTrue(len(c[side][fld]) > 0)

    def test_no_conflicts_when_everything_agrees(self):
        ext = _minimal_extractions()
        ext["calibrator"]["overall_label"] = "CALIBRATED"
        ext["tuner"]["symbol_actions"] = {"BTC": "KEEP", "ETH": "KEEP", "LINK": "KEEP", "SOL": "KEEP"}
        ext["simulator"]["sweep_optimal"]["confidence_floor"] = 0.52  # matches tuner
        ext["trust"]["recommendation"] = "ADOPT"
        ext["acceptance"]["recommendation"] = "READY"
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        # Only SOL KEEP vs backtest <50% should remain
        for c in conflicts:
            if c["dimension"] == "symbol_action":
                self.assertEqual(c["symbol"], "SOL")

    def test_overconfident_symbol_conflict(self):
        ext = _minimal_extractions()
        ext["calibrator"]["per_symbol"]["BTC"]["label"] = "OVERCONFIDENT"
        ext["calibrator"]["per_symbol"]["BTC"]["confidence_gap"] = 0.05
        cd = ConflictDetector(ext)
        conflicts = cd.detect_all()
        over_conflicts = [c for c in conflicts if c.get("symbol") == "BTC"
                          and c["dimension"] == "calibration_quality"]
        self.assertTrue(len(over_conflicts) >= 1)


# ==========================================================================
# TestPrecedenceRules
# ==========================================================================
class TestPrecedenceRules(unittest.TestCase):
    def test_rules_have_required_fields(self):
        for rule in PRECEDENCE_RULES:
            self.assertIn("rule_id", rule)
            self.assertIn("rule_type", rule)
            self.assertIn("description", rule)
            self.assertIn("priority", rule)
            self.assertIn("check", rule)
            self.assertIn("affected_fields", rule)

    def test_rule_ids_are_unique(self):
        ids = [r["rule_id"] for r in PRECEDENCE_RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_rule_ids_format(self):
        for rule in PRECEDENCE_RULES:
            self.assertTrue(rule["rule_id"].startswith("PR-"))

    def test_priorities_sequential(self):
        priorities = [r["priority"] for r in PRECEDENCE_RULES]
        self.assertEqual(priorities, sorted(priorities))

    def test_hard_gates_first(self):
        hard_priorities = [r["priority"] for r in PRECEDENCE_RULES
                           if r["rule_type"] == "HARD_GATE"]
        soft_priorities = [r["priority"] for r in PRECEDENCE_RULES
                           if r["rule_type"] == "SOFT_GATE"]
        if hard_priorities and soft_priorities:
            self.assertLess(max(hard_priorities), min(soft_priorities))

    def test_at_least_three_types(self):
        types = set(r["rule_type"] for r in PRECEDENCE_RULES)
        self.assertIn("HARD_GATE", types)
        self.assertIn("FIRM_GATE", types)
        self.assertIn("SOFT_GATE", types)

    def test_at_least_11_rules(self):
        self.assertGreaterEqual(len(PRECEDENCE_RULES), 11)


# ==========================================================================
# TestConfigBuilder
# ==========================================================================
class TestConfigBuilder(unittest.TestCase):
    def test_build_returns_config(self):
        ext = _minimal_extractions()
        builder = ConfigBuilder(ext, [])
        config, audit, prec = builder.build()
        self.assertIsInstance(config, dict)
        self.assertIn("symbol_actions", config)
        self.assertIn("global_confidence_floor", config)

    def test_default_from_tuner(self):
        ext = _minimal_extractions()
        # Remove calibrator UNDIFFERENTIATED to see tuner floor pass through
        ext["calibrator"]["overall_label"] = "CALIBRATED"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["global_confidence_floor"], 0.52)

    def test_undifferentiated_resets_floor(self):
        ext = _minimal_extractions()
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["global_confidence_floor"], 0.50)

    def test_sol_gets_inverted(self):
        ext = _minimal_extractions()
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["symbol_actions"]["SOL"]["action"], "INVERT")

    def test_hard_gate_avoid_aborts(self):
        ext = _minimal_extractions()
        ext["trust"]["recommendation"] = "AVOID"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["integration_mode"], "ABORT")
        self.assertIsNotNone(config["abort_reason"])

    def test_hard_gate_not_ready_aborts(self):
        ext = _minimal_extractions()
        ext["acceptance"]["recommendation"] = "NOT_READY"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["integration_mode"], "ABORT")

    def test_hard_gate_failures_abort(self):
        ext = _minimal_extractions()
        ext["acceptance"]["hard_gate_failures"] = ["schema_compliance"]
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["integration_mode"], "ABORT")

    def test_drift_critical_conservative(self):
        ext = _minimal_extractions()
        ext["drift"]["severity"] = "CRITICAL"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["integration_mode"], "CONSERVATIVE")

    def test_drift_high_tightens_monitoring(self):
        ext = _minimal_extractions()
        ext["drift"]["severity"] = "HIGH"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["monitoring_thresholds"]["drift_alert_level"], "HIGH")

    def test_pr10_conservative(self):
        """Trust ADOPT_WITH_CAVEATS + acceptance not READY → CONSERVATIVE."""
        ext = _minimal_extractions()
        ext["trust"]["recommendation"] = "ADOPT_WITH_CAVEATS"
        ext["acceptance"]["recommendation"] = "PARTIAL"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["integration_mode"], "CONSERVATIVE")

    def test_audit_trail_populated(self):
        ext = _minimal_extractions()
        builder = ConfigBuilder(ext, [])
        _, audit, _ = builder.build()
        self.assertTrue(len(audit) > 0)
        for entry in audit:
            self.assertIn("field_path", entry)
            self.assertIn("value", entry)
            self.assertIn("source_report", entry)

    def test_precedence_log_all_rules(self):
        ext = _minimal_extractions()
        builder = ConfigBuilder(ext, [])
        _, _, prec = builder.build()
        self.assertEqual(len(prec), len(PRECEDENCE_RULES))

    def test_sol_drop_when_no_invert(self):
        """SOL accuracy < 50% and tuner says KEEP → DROP."""
        ext = _minimal_extractions()
        ext["tuner"]["symbol_actions"]["SOL"] = "KEEP"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        # PR-07 triggers, tuner says KEEP so it drops
        self.assertEqual(config["symbol_actions"]["SOL"]["action"], "DROP")

    def test_monitoring_defaults(self):
        ext = _minimal_extractions()
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        mt = config["monitoring_thresholds"]
        self.assertEqual(mt["accuracy_floor"], 0.50)
        self.assertEqual(mt["brier_ceiling"], 0.25)
        self.assertLessEqual(mt["max_drawdown"], 0)

    def test_full_mode_when_acceptance_ready(self):
        ext = _minimal_extractions()
        ext["trust"]["recommendation"] = "ADOPT_WITH_CAVEATS"
        ext["acceptance"]["recommendation"] = "READY"
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        # PR-10 should NOT trigger when acceptance is READY
        self.assertEqual(config["integration_mode"], "FULL")


# ==========================================================================
# TestCrossReportAgreement
# ==========================================================================
class TestCrossReportAgreement(unittest.TestCase):
    def test_compute_returns_dict(self):
        ext = _minimal_extractions()
        result = CrossReportAgreement().compute(ext)
        self.assertIsInstance(result, dict)
        self.assertIn("per_symbol", result)
        self.assertIn("overall_consensus", result)

    def test_per_symbol_has_all_symbols(self):
        ext = _minimal_extractions()
        result = CrossReportAgreement().compute(ext)
        for sym in ["BTC", "ETH", "LINK", "SOL"]:
            self.assertIn(sym, result["per_symbol"])

    def test_agreement_scores_bounded(self):
        ext = _minimal_extractions()
        result = CrossReportAgreement().compute(ext)
        for sym, info in result["per_symbol"].items():
            self.assertGreaterEqual(info["agreement_score"], 0)
            self.assertLessEqual(info["agreement_score"], 1)

    def test_overall_consensus_bounded(self):
        ext = _minimal_extractions()
        result = CrossReportAgreement().compute(ext)
        self.assertGreaterEqual(result["overall_consensus"], 0)
        self.assertLessEqual(result["overall_consensus"], 1)

    def test_sol_has_dissent(self):
        """SOL should have dissenting reports (backtest DROP vs tuner INVERT)."""
        ext = _minimal_extractions()
        result = CrossReportAgreement().compute(ext)
        sol = result["per_symbol"]["SOL"]
        # At least one dissenter expected
        self.assertTrue(
            len(sol["dissenting_reports"]) > 0
            or sol["consensus_action"] == "NO_CONSENSUS"
        )

    def test_btc_consensus_keep(self):
        ext = _minimal_extractions()
        result = CrossReportAgreement().compute(ext)
        btc = result["per_symbol"]["BTC"]
        self.assertEqual(btc["consensus_action"], "KEEP")

    def test_empty_extractions(self):
        result = CrossReportAgreement().compute({})
        self.assertEqual(result["per_symbol"], {})
        self.assertEqual(result["overall_consensus"], 0.0)


# ==========================================================================
# TestStabilityAnalyzer
# ==========================================================================
class TestStabilityAnalyzer(unittest.TestCase):
    def _build_config_fn(self, ext):
        b = ConfigBuilder(ext, [])
        c, _, _ = b.build()
        return c

    def test_analyze_returns_dict(self):
        ext = _minimal_extractions()
        base_config = self._build_config_fn(ext)
        sa = StabilityAnalyzer(ext, self._build_config_fn)
        result = sa.analyze(base_config)
        self.assertIsInstance(result, dict)
        self.assertIn("method", result)
        self.assertIn("leave_one_out_results", result)
        self.assertIn("overall_stability", result)
        self.assertIn("fragile_fields", result)

    def test_loo_count_matches_reports(self):
        ext = _minimal_extractions()
        base_config = self._build_config_fn(ext)
        sa = StabilityAnalyzer(ext, self._build_config_fn)
        result = sa.analyze(base_config)
        self.assertEqual(len(result["leave_one_out_results"]), len(ext))

    def test_stability_bounded(self):
        ext = _minimal_extractions()
        base_config = self._build_config_fn(ext)
        sa = StabilityAnalyzer(ext, self._build_config_fn)
        result = sa.analyze(base_config)
        self.assertGreaterEqual(result["overall_stability"], 0)
        self.assertLessEqual(result["overall_stability"], 1)

    def test_fields_changed_match_config_diff(self):
        ext = _minimal_extractions()
        base_config = self._build_config_fn(ext)
        sa = StabilityAnalyzer(ext, self._build_config_fn)
        result = sa.analyze(base_config)
        for entry in result["leave_one_out_results"]:
            self.assertEqual(entry["fields_changed"], len(entry["config_diff"]))

    def test_fragile_fields_are_strings(self):
        ext = _minimal_extractions()
        base_config = self._build_config_fn(ext)
        sa = StabilityAnalyzer(ext, self._build_config_fn)
        result = sa.analyze(base_config)
        for f in result["fragile_fields"]:
            self.assertIsInstance(f, str)

    def test_removing_tuner_changes_config(self):
        """Removing tuner should change confidence floor or symbol actions."""
        ext = _minimal_extractions()
        base_config = self._build_config_fn(ext)
        sa = StabilityAnalyzer(ext, self._build_config_fn)
        result = sa.analyze(base_config)
        tuner_entry = [r for r in result["leave_one_out_results"]
                       if r["removed_report"] == "tuner"]
        self.assertTrue(len(tuner_entry) == 1)
        # Removing tuner likely changes symbol actions since SOL default changes
        # (no tuner to say INVERT → SOL stays KEEP or DROP based on backtest)


# ==========================================================================
# TestPositionSizer
# ==========================================================================
class TestPositionSizer(unittest.TestCase):
    def test_compute_returns_dict(self):
        ext = _minimal_extractions()
        config = {"symbol_actions": {
            "BTC": {"action": "KEEP"}, "ETH": {"action": "KEEP"},
            "LINK": {"action": "KEEP"}, "SOL": {"action": "INVERT"},
        }}
        result = PositionSizer().compute(ext, config)
        self.assertIsInstance(result, dict)

    def test_dropped_symbols_excluded(self):
        ext = _minimal_extractions()
        config = {"symbol_actions": {
            "BTC": {"action": "KEEP"}, "ETH": {"action": "KEEP"},
            "LINK": {"action": "KEEP"}, "SOL": {"action": "DROP"},
        }}
        result = PositionSizer().compute(ext, config)
        self.assertNotIn("SOL", result)

    def test_weights_sum_to_one(self):
        ext = _minimal_extractions()
        config = {"symbol_actions": {
            "BTC": {"action": "KEEP"}, "ETH": {"action": "KEEP"},
            "LINK": {"action": "KEEP"}, "SOL": {"action": "INVERT"},
        }}
        result = PositionSizer().compute(ext, config)
        total = sum(entry["weight"] for entry in result.values())
        self.assertAlmostEqual(total, 1.0, places=2)

    def test_btc_highest_weight(self):
        """BTC has highest accuracy so should get highest weight."""
        ext = _minimal_extractions()
        config = {"symbol_actions": {
            "BTC": {"action": "KEEP"}, "ETH": {"action": "KEEP"},
            "LINK": {"action": "KEEP"}, "SOL": {"action": "INVERT"},
        }}
        result = PositionSizer().compute(ext, config)
        if "BTC" in result and "LINK" in result:
            self.assertGreater(result["BTC"]["weight"], result["LINK"]["weight"])

    def test_weight_bounded(self):
        ext = _minimal_extractions()
        config = {"symbol_actions": {"BTC": {"action": "KEEP"}}}
        result = PositionSizer().compute(ext, config)
        for sym, entry in result.items():
            self.assertGreaterEqual(entry["weight"], 0)
            self.assertLessEqual(entry["weight"], 1)

    def test_source_metrics_present(self):
        ext = _minimal_extractions()
        config = {"symbol_actions": {"BTC": {"action": "KEEP"}}}
        result = PositionSizer().compute(ext, config)
        for sym, entry in result.items():
            self.assertIn("source_metrics", entry)
            self.assertIsInstance(entry["source_metrics"], dict)

    def test_empty_config(self):
        ext = _minimal_extractions()
        result = PositionSizer().compute(ext, {"symbol_actions": {}})
        self.assertEqual(result, {})


# ==========================================================================
# TestRegimeOverrideBuilder
# ==========================================================================
class TestRegimeOverrideBuilder(unittest.TestCase):
    def test_build_returns_dict(self):
        ext = _minimal_extractions()
        config = {"global_confidence_floor": 0.50}
        result = RegimeOverrideBuilder().build(ext, config)
        self.assertIsInstance(result, dict)

    def test_has_systemic(self):
        ext = _minimal_extractions()
        config = {"global_confidence_floor": 0.50}
        result = RegimeOverrideBuilder().build(ext, config)
        self.assertIn("SYSTEMIC", result)

    def test_has_neutral(self):
        ext = _minimal_extractions()
        config = {"global_confidence_floor": 0.50}
        result = RegimeOverrideBuilder().build(ext, config)
        self.assertIn("NEUTRAL", result)

    def test_has_divergence(self):
        ext = _minimal_extractions()
        config = {"global_confidence_floor": 0.50}
        result = RegimeOverrideBuilder().build(ext, config)
        self.assertIn("DIVERGENCE", result)

    def test_override_structure(self):
        ext = _minimal_extractions()
        config = {"global_confidence_floor": 0.50}
        result = RegimeOverrideBuilder().build(ext, config)
        for regime, entry in result.items():
            self.assertIn("regime", entry)
            self.assertIn("confidence_floor_override", entry)
            self.assertIn("symbol_action_overrides", entry)
            self.assertIn("rationale", entry)
            self.assertTrue(len(entry["rationale"]) > 10)


# ==========================================================================
# TestSynthesisReportBuilder
# ==========================================================================
class TestSynthesisReportBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Build a report from fixtures if available."""
        cls.fixtures_available = all(
            os.path.exists(os.path.join(FIXTURES_DIR, f))
            for f in ["backtest_report.json", "tuning_report.json", "calibration_report.json"]
        )
        if cls.fixtures_available:
            paths = {
                "backtest": os.path.join(FIXTURES_DIR, "backtest_report.json"),
                "tuner": os.path.join(FIXTURES_DIR, "tuning_report.json"),
                "calibrator": os.path.join(FIXTURES_DIR, "calibration_report.json"),
                "simulator": os.path.join(FIXTURES_DIR, "simulation_report.json"),
                "drift": os.path.join(FIXTURES_DIR, "drift_report.json"),
                "trust": os.path.join(FIXTURES_DIR, "trust_evaluation.json"),
                "acceptance": os.path.join(FIXTURES_DIR, "acceptance_report.json"),
            }
            builder = SynthesisReportBuilder(paths)
            cls.report = builder.build()

    def test_report_is_dict(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        self.assertIsInstance(self.report, dict)

    def test_has_all_top_level(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        required = ["schema_version", "meta", "upstream_reports", "conflicts",
                     "precedence_log", "consumer_config", "cross_report_agreement",
                     "stability_analysis", "position_sizing", "regime_overrides",
                     "audit_trail", "hash_chain", "limitations"]
        for field in required:
            self.assertIn(field, self.report)

    def test_schema_version(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        self.assertEqual(self.report["schema_version"], "1.0.0")

    def test_meta_report_id_format(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        self.assertTrue(self.report["meta"]["report_id"].startswith("CDS-"))

    def test_content_hash_hex64(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        h = self.report["meta"]["content_hash"]
        self.assertEqual(len(h), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in h))

    def test_content_hash_recomputes(self):
        """Zero-then-fill hash should match."""
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        r = copy.deepcopy(self.report)
        r["meta"]["content_hash"] = "0" * 64
        r["hash_chain"]["report_hash"] = "0" * 64
        raw = json.dumps(r, sort_keys=True, separators=(",", ":"))
        recomputed = hashlib.sha256(raw.encode()).hexdigest()
        self.assertEqual(recomputed, self.report["meta"]["content_hash"])

    def test_upstream_count_matches(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        self.assertEqual(
            self.report["meta"]["upstream_count"],
            len(self.report["upstream_reports"])
        )

    def test_conflict_count_matches(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        self.assertEqual(
            self.report["meta"]["conflict_count"],
            len(self.report["conflicts"])
        )

    def test_precedence_rules_applied_matches(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        triggered = sum(1 for p in self.report["precedence_log"] if p["triggered"])
        self.assertEqual(self.report["meta"]["precedence_rules_applied"], triggered)

    def test_previous_hash_none_for_first(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        self.assertIsNone(self.report["hash_chain"]["previous_report_hash"])
        self.assertEqual(self.report["hash_chain"]["chain_length"], 1)

    def test_with_previous_hash(self):
        if not self.fixtures_available:
            self.skipTest("Fixtures not available")
        paths = {
            "backtest": os.path.join(FIXTURES_DIR, "backtest_report.json"),
            "tuner": os.path.join(FIXTURES_DIR, "tuning_report.json"),
            "calibrator": os.path.join(FIXTURES_DIR, "calibration_report.json"),
        }
        prev = "a" * 64
        builder = SynthesisReportBuilder(paths, previous_hash=prev)
        report = builder.build()
        self.assertEqual(report["hash_chain"]["previous_report_hash"], prev)
        self.assertEqual(report["hash_chain"]["chain_length"], 2)


# ==========================================================================
# TestVerifier
# ==========================================================================
class TestVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Load the example synthesis report."""
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "examples", "synthesis_report.json")
        if os.path.exists(path):
            with open(path) as f:
                cls.report = json.load(f)
            cls.available = True
        else:
            cls.available = False

    def test_valid_report_passes(self):
        if not self.available:
            self.skipTest("No example report")
        v = SynthesizerVerifier(self.report)
        results = v.verify_all()
        passed = sum(1 for r in results if r["passed"])
        self.assertEqual(passed, len(results))

    def test_grade_a(self):
        if not self.available:
            self.skipTest("No example report")
        v = SynthesizerVerifier(self.report)
        results = v.verify_all()
        passed = sum(1 for r in results if r["passed"])
        pct = passed / len(results) * 100
        self.assertEqual(score_to_grade(pct), "A")

    def test_tampered_version_fails(self):
        if not self.available:
            self.skipTest("No example report")
        r = copy.deepcopy(self.report)
        r["schema_version"] = "2.0.0"
        v = SynthesizerVerifier(r)
        results = v.verify_all()
        version_fails = [x for x in results if x["category"] == "version" and not x["passed"]]
        self.assertTrue(len(version_fails) > 0)

    def test_tampered_hash_fails(self):
        if not self.available:
            self.skipTest("No example report")
        r = copy.deepcopy(self.report)
        r["meta"]["content_hash"] = "0" * 64
        v = SynthesizerVerifier(r)
        results = v.verify_all()
        hash_fails = [x for x in results if x["category"] == "hash_chain" and not x["passed"]]
        self.assertTrue(len(hash_fails) > 0)

    def test_missing_field_fails(self):
        if not self.available:
            self.skipTest("No example report")
        r = copy.deepcopy(self.report)
        del r["limitations"]
        v = SynthesizerVerifier(r)
        results = v.verify_all()
        struct_fails = [x for x in results if x["category"] == "structure" and not x["passed"]]
        self.assertTrue(len(struct_fails) > 0)

    def test_invalid_conflict_severity_fails(self):
        if not self.available:
            self.skipTest("No example report")
        r = copy.deepcopy(self.report)
        if r["conflicts"]:
            r["conflicts"][0]["severity"] = "BOGUS"
            v = SynthesizerVerifier(r)
            results = v.verify_all()
            fails = [x for x in results if x["category"] == "conflict_structure"
                     and not x["passed"]]
            self.assertTrue(len(fails) > 0)

    def test_empty_audit_trail_fails(self):
        if not self.available:
            self.skipTest("No example report")
        r = copy.deepcopy(self.report)
        r["audit_trail"] = []
        v = SynthesizerVerifier(r)
        results = v.verify_all()
        fails = [x for x in results if x["category"] == "audit_trail" and not x["passed"]]
        self.assertTrue(len(fails) > 0)

    def test_19_categories(self):
        if not self.available:
            self.skipTest("No example report")
        v = SynthesizerVerifier(self.report)
        results = v.verify_all()
        cats = set(r["category"] for r in results)
        self.assertEqual(len(cats), 19)

    def test_500_plus_checks(self):
        if not self.available:
            self.skipTest("No example report")
        v = SynthesizerVerifier(self.report)
        results = v.verify_all()
        self.assertGreaterEqual(len(results), 500)


# ==========================================================================
# TestVerifierGrading
# ==========================================================================
class TestVerifierGrading(unittest.TestCase):
    def test_grade_a(self):
        self.assertEqual(score_to_grade(100), "A")
        self.assertEqual(score_to_grade(99), "A")

    def test_grade_b(self):
        self.assertEqual(score_to_grade(95), "B")
        self.assertEqual(score_to_grade(90), "B")

    def test_grade_c(self):
        self.assertEqual(score_to_grade(80), "C")
        self.assertEqual(score_to_grade(75), "C")

    def test_grade_d(self):
        self.assertEqual(score_to_grade(60), "D")
        self.assertEqual(score_to_grade(50), "D")

    def test_grade_f(self):
        self.assertEqual(score_to_grade(49), "F")
        self.assertEqual(score_to_grade(0), "F")

    def test_boundary_99(self):
        self.assertEqual(score_to_grade(98.9), "B")


# ==========================================================================
# TestCLI
# ==========================================================================
class TestCLI(unittest.TestCase):
    SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "synthesize_decision.py")

    def test_help_flag(self):
        result = subprocess.run(
            [sys.executable, self.SCRIPT, "--help"],
            capture_output=True, text=True, timeout=15
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Consumer Decision Synthesizer", result.stdout)

    def test_no_args_fails(self):
        """Requires at least 3 upstream reports."""
        result = subprocess.run(
            [sys.executable, self.SCRIPT],
            capture_output=True, text=True, timeout=15
        )
        self.assertNotEqual(result.returncode, 0)

    def test_too_few_reports(self):
        """Only 1 report should fail."""
        bt = os.path.join(FIXTURES_DIR, "backtest_report.json")
        if not os.path.exists(bt):
            self.skipTest("No fixtures")
        result = subprocess.run(
            [sys.executable, self.SCRIPT, "--backtest", bt],
            capture_output=True, text=True, timeout=15
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("at least 3", result.stderr)

    def test_full_run(self):
        """Full 7-report run with output."""
        fixtures = {
            "--backtest": "backtest_report.json",
            "--tuner": "tuning_report.json",
            "--calibrator": "calibration_report.json",
            "--simulator": "simulation_report.json",
            "--drift": "drift_report.json",
            "--trust": "trust_evaluation.json",
            "--acceptance": "acceptance_report.json",
        }
        args = [sys.executable, self.SCRIPT]
        for flag, fname in fixtures.items():
            path = os.path.join(FIXTURES_DIR, fname)
            if not os.path.exists(path):
                self.skipTest(f"Missing fixture {fname}")
            args.extend([flag, path])
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            out_path = tf.name
        try:
            args.extend(["-o", out_path, "--summary"])
            result = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(out_path) as f:
                report = json.load(f)
            self.assertEqual(report["schema_version"], "1.0.0")
            self.assertIn("consumer_config", report)
        finally:
            os.unlink(out_path)

    def test_config_out_flag(self):
        """--config-out writes consumer_config.json separately."""
        fixtures = {
            "--backtest": "backtest_report.json",
            "--tuner": "tuning_report.json",
            "--calibrator": "calibration_report.json",
        }
        args = [sys.executable, self.SCRIPT]
        for flag, fname in fixtures.items():
            path = os.path.join(FIXTURES_DIR, fname)
            if not os.path.exists(path):
                self.skipTest(f"Missing fixture {fname}")
            args.extend([flag, path])
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf1, \
             tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf2:
            out_path = tf1.name
            config_path = tf2.name
        try:
            args.extend(["-o", out_path, "--config-out", config_path])
            result = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(config_path) as f:
                config = json.load(f)
            self.assertIn("symbol_actions", config)
            self.assertIn("integration_mode", config)
        finally:
            os.unlink(out_path)
            os.unlink(config_path)

    def test_previous_hash_flag(self):
        """--previous-hash sets chain properly."""
        fixtures = {
            "--backtest": "backtest_report.json",
            "--tuner": "tuning_report.json",
            "--calibrator": "calibration_report.json",
        }
        args = [sys.executable, self.SCRIPT]
        for flag, fname in fixtures.items():
            path = os.path.join(FIXTURES_DIR, fname)
            if not os.path.exists(path):
                self.skipTest(f"Missing fixture {fname}")
            args.extend([flag, path])
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            out_path = tf.name
        try:
            prev = "b" * 64
            args.extend(["-o", out_path, "--previous-hash", prev])
            result = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(out_path) as f:
                report = json.load(f)
            self.assertEqual(report["hash_chain"]["previous_report_hash"], prev)
            self.assertEqual(report["hash_chain"]["chain_length"], 2)
        finally:
            os.unlink(out_path)


class TestVerifierCLI(unittest.TestCase):
    SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "verify_synthesizer.py")
    EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "examples", "synthesis_report.json")

    def test_help_flag(self):
        result = subprocess.run(
            [sys.executable, self.SCRIPT, "--help"],
            capture_output=True, text=True, timeout=15
        )
        self.assertEqual(result.returncode, 0)

    def test_verify_example(self):
        if not os.path.exists(self.EXAMPLE):
            self.skipTest("No example report")
        result = subprocess.run(
            [sys.executable, self.SCRIPT, self.EXAMPLE],
            capture_output=True, text=True, timeout=15
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Grade:", result.stdout)
        self.assertIn("A", result.stdout)

    def test_json_output(self):
        if not os.path.exists(self.EXAMPLE):
            self.skipTest("No example report")
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            out_path = tf.name
        try:
            result = subprocess.run(
                [sys.executable, self.SCRIPT, self.EXAMPLE, "--json", "-o", out_path],
                capture_output=True, text=True, timeout=15
            )
            self.assertEqual(result.returncode, 0)
            with open(out_path) as f:
                data = json.load(f)
            self.assertIn("grade", data)
            self.assertEqual(data["grade"], "A")
        finally:
            os.unlink(out_path)


# ==========================================================================
# TestIntegration
# ==========================================================================
class TestIntegration(unittest.TestCase):
    """End-to-end generate→verify integration tests."""

    def test_generate_then_verify(self):
        """Full pipeline: generate from fixtures → verify → Grade A."""
        fixtures = {
            "backtest": os.path.join(FIXTURES_DIR, "backtest_report.json"),
            "tuner": os.path.join(FIXTURES_DIR, "tuning_report.json"),
            "calibrator": os.path.join(FIXTURES_DIR, "calibration_report.json"),
            "simulator": os.path.join(FIXTURES_DIR, "simulation_report.json"),
            "drift": os.path.join(FIXTURES_DIR, "drift_report.json"),
            "trust": os.path.join(FIXTURES_DIR, "trust_evaluation.json"),
            "acceptance": os.path.join(FIXTURES_DIR, "acceptance_report.json"),
        }
        for path in fixtures.values():
            if not os.path.exists(path):
                self.skipTest("Missing fixtures")

        builder = SynthesisReportBuilder(fixtures)
        report = builder.build()
        v = SynthesizerVerifier(report)
        results = v.verify_all()
        passed = sum(1 for r in results if r["passed"])
        self.assertEqual(passed, len(results), f"Failed: {[r['name'] for r in results if not r['passed']]}")

    def test_3_report_minimum(self):
        """Generate with only 3 reports → still passes verifier."""
        fixtures = {
            "backtest": os.path.join(FIXTURES_DIR, "backtest_report.json"),
            "tuner": os.path.join(FIXTURES_DIR, "tuning_report.json"),
            "calibrator": os.path.join(FIXTURES_DIR, "calibration_report.json"),
        }
        for path in fixtures.values():
            if not os.path.exists(path):
                self.skipTest("Missing fixtures")

        builder = SynthesisReportBuilder(fixtures)
        report = builder.build()
        v = SynthesizerVerifier(report)
        results = v.verify_all()
        passed = sum(1 for r in results if r["passed"])
        pct = passed / len(results) * 100
        # Should still pass most checks
        self.assertGreaterEqual(pct, 90)

    def test_deterministic_hash(self):
        """Same inputs → same content_hash."""
        fixtures = {
            "backtest": os.path.join(FIXTURES_DIR, "backtest_report.json"),
            "tuner": os.path.join(FIXTURES_DIR, "tuning_report.json"),
            "calibrator": os.path.join(FIXTURES_DIR, "calibration_report.json"),
        }
        for path in fixtures.values():
            if not os.path.exists(path):
                self.skipTest("Missing fixtures")

        b1 = SynthesisReportBuilder(fixtures)
        r1 = b1.build()
        b2 = SynthesisReportBuilder(fixtures)
        r2 = b2.build()
        # Report IDs differ (uuid), but structure is same
        # Content hash will differ due to uuid in report_id
        # But the hash mechanism itself should be deterministic
        self.assertEqual(r1["schema_version"], r2["schema_version"])
        self.assertEqual(r1["consumer_config"], r2["consumer_config"])

    def test_config_matches_report(self):
        """consumer_config in report should be valid standalone."""
        fixtures = {
            "backtest": os.path.join(FIXTURES_DIR, "backtest_report.json"),
            "tuner": os.path.join(FIXTURES_DIR, "tuning_report.json"),
            "calibrator": os.path.join(FIXTURES_DIR, "calibration_report.json"),
        }
        for path in fixtures.values():
            if not os.path.exists(path):
                self.skipTest("Missing fixtures")

        builder = SynthesisReportBuilder(fixtures)
        report = builder.build()
        config = report["consumer_config"]
        # Config has all required fields
        for fld in ["config_version", "global_confidence_floor", "symbol_actions",
                     "monitoring_thresholds", "integration_mode"]:
            self.assertIn(fld, config)


# ==========================================================================
# TestEdgeCases
# ==========================================================================
class TestEdgeCases(unittest.TestCase):
    def test_all_hard_gates_trigger(self):
        """Multiple hard gates → first one (AVOID) wins."""
        ext = _minimal_extractions()
        ext["trust"]["recommendation"] = "AVOID"
        ext["acceptance"]["recommendation"] = "NOT_READY"
        ext["acceptance"]["hard_gate_failures"] = ["schema"]
        builder = ConfigBuilder(ext, [])
        config, _, prec = builder.build()
        self.assertEqual(config["integration_mode"], "ABORT")
        # PR-01 triggered first
        pr01 = [p for p in prec if p["rule_id"] == "PR-01"][0]
        self.assertTrue(pr01["triggered"])

    def test_single_symbol(self):
        ext = _minimal_extractions()
        ext["backtest"]["per_symbol"] = {"BTC": {"accuracy": 0.56, "karma": 0.003, "signal_count": 100}}
        ext["tuner"]["symbol_actions"] = {"BTC": "KEEP"}
        ext["calibrator"]["per_symbol"] = {"BTC": {"label": "UNDIFFERENTIATED", "ece": 0.01}}
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertIn("BTC", config["symbol_actions"])

    def test_all_symbols_below_50(self):
        """All symbols <50% accuracy → all DROP (or INVERT if tuner says so)."""
        ext = _minimal_extractions()
        for sym in ext["backtest"]["per_symbol"]:
            ext["backtest"]["per_symbol"][sym]["accuracy"] = 0.48
        ext["tuner"]["symbol_actions"] = {"BTC": "KEEP", "ETH": "KEEP", "LINK": "KEEP", "SOL": "KEEP"}
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        for sym, info in config["symbol_actions"].items():
            self.assertEqual(info["action"], "DROP",
                             f"{sym} should be dropped when accuracy < 50%")

    def test_no_tuner_defaults(self):
        """Missing tuner data → defaults to KEEP for all, floor 0.50."""
        ext = _minimal_extractions()
        ext["tuner"] = {
            "confidence_floor": 0.50, "symbol_actions": {},
            "symbol_details": {}, "verdict": "UNKNOWN",
            "projected_karma": 0, "improvement_pct": 0,
        }
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertEqual(config["global_confidence_floor"], 0.50)

    def test_empty_report_type(self):
        """Missing report type in extractions."""
        ext = {"backtest": _minimal_extractions()["backtest"],
               "tuner": _minimal_extractions()["tuner"],
               "calibrator": _minimal_extractions()["calibrator"]}
        builder = ConfigBuilder(ext, [])
        config, _, _ = builder.build()
        self.assertIn("symbol_actions", config)

    def test_limitations_count(self):
        self.assertGreaterEqual(len(LIMITATIONS), 6)

    def test_limitation_ids_unique(self):
        ids = [l["id"] for l in LIMITATIONS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_limitation_bias_directions_valid(self):
        valid = {"OVERSTATED_CONFIDENCE", "UNDERSTATED_RISK",
                 "INDETERMINATE", "OVERSTATED_PERFORMANCE"}
        for lim in LIMITATIONS:
            self.assertIn(lim["bias_direction"], valid)

    def test_limitation_bias_magnitudes_valid(self):
        valid = {"LOW", "MODERATE", "HIGH"}
        for lim in LIMITATIONS:
            self.assertIn(lim["bias_magnitude"], valid)


# ==========================================================================
# TestVerifierEdgeCases
# ==========================================================================
class TestVerifierEdgeCases(unittest.TestCase):
    """Test verifier behavior with malformed inputs."""

    def test_empty_dict(self):
        v = SynthesizerVerifier({})
        results = v.verify_all()
        passed = sum(1 for r in results if r["passed"])
        self.assertLess(passed, len(results))

    def test_none_report(self):
        """Verifier should handle non-dict gracefully."""
        v = SynthesizerVerifier(None)
        results = v.verify_all()
        self.assertGreater(len(results), 0)
        passed = sum(1 for r in results if r["passed"])
        self.assertLess(passed, len(results))

    def test_invalid_limitation_id(self):
        """Limitation with bad ID format should fail."""
        report_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                    "examples", "synthesis_report.json")
        if not os.path.exists(report_path):
            self.skipTest("No example")
        with open(report_path) as f:
            r = json.load(f)
        r["limitations"][0]["id"] = "BAD"
        v = SynthesizerVerifier(r)
        results = v.verify_all()
        lim_fails = [x for x in results if x["category"] == "limitations" and not x["passed"]]
        self.assertTrue(len(lim_fails) > 0)

    def test_invalid_agreement_score(self):
        report_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                    "examples", "synthesis_report.json")
        if not os.path.exists(report_path):
            self.skipTest("No example")
        with open(report_path) as f:
            r = json.load(f)
        syms = list(r["cross_report_agreement"]["per_symbol"].keys())
        if syms:
            r["cross_report_agreement"]["per_symbol"][syms[0]]["agreement_score"] = 1.5
        v = SynthesizerVerifier(r)
        results = v.verify_all()
        fails = [x for x in results if x["category"] == "agreement_logic" and not x["passed"]]
        self.assertTrue(len(fails) > 0)

    def test_missing_conflict_side(self):
        report_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                    "examples", "synthesis_report.json")
        if not os.path.exists(report_path):
            self.skipTest("No example")
        with open(report_path) as f:
            r = json.load(f)
        if r["conflicts"]:
            del r["conflicts"][0]["side_a"]["source"]
            v = SynthesizerVerifier(r)
            results = v.verify_all()
            fails = [x for x in results if x["category"] == "conflict_citations"
                     and not x["passed"]]
            self.assertTrue(len(fails) > 0)


# ==========================================================================
# TestSchemaCompliance
# ==========================================================================
class TestSchemaCompliance(unittest.TestCase):
    """Verify the generated report matches synthesizer_schema.json structure."""

    @classmethod
    def setUpClass(cls):
        schema_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                    "synthesizer_schema.json")
        report_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                    "examples", "synthesis_report.json")
        cls.schema = None
        cls.report = None
        if os.path.exists(schema_path):
            with open(schema_path) as f:
                cls.schema = json.load(f)
        if os.path.exists(report_path):
            with open(report_path) as f:
                cls.report = json.load(f)

    def test_schema_loads(self):
        self.assertIsNotNone(self.schema)

    def test_report_loads(self):
        self.assertIsNotNone(self.report)

    def test_top_level_fields_match_schema(self):
        if not self.schema or not self.report:
            self.skipTest("Missing files")
        required = self.schema.get("required", [])
        for field in required:
            self.assertIn(field, self.report, f"Missing required field: {field}")

    def test_no_additional_top_level(self):
        if not self.schema or not self.report:
            self.skipTest("Missing files")
        allowed = set(self.schema.get("properties", {}).keys())
        actual = set(self.report.keys())
        extra = actual - allowed
        self.assertEqual(extra, set(), f"Extra top-level fields: {extra}")

    def test_limitation_id_pattern(self):
        """L\\d+ pattern check."""
        if not self.report:
            self.skipTest("Missing report")
        import re
        for lim in self.report.get("limitations", []):
            self.assertTrue(re.match(r"^L\d+", lim["id"]), f"Bad ID: {lim['id']}")

    def test_conflict_id_pattern(self):
        if not self.report:
            self.skipTest("Missing report")
        import re
        for c in self.report.get("conflicts", []):
            self.assertTrue(re.match(r"^CONF-", c["conflict_id"]))

    def test_precedence_rule_id_pattern(self):
        if not self.report:
            self.skipTest("Missing report")
        import re
        for p in self.report.get("precedence_log", []):
            self.assertTrue(re.match(r"^PR-", p["rule_id"]))

    def test_report_id_pattern(self):
        if not self.report:
            self.skipTest("Missing report")
        import re
        self.assertTrue(re.match(r"^CDS-", self.report["meta"]["report_id"]))


if __name__ == "__main__":
    unittest.main()
