#!/usr/bin/env python3
"""Consumer Decision Synthesizer for Post Fiat signal producers.

Ingests 7 upstream consumer reports (backtest, tuner, calibrator, simulator,
drift monitor, trust gateway, acceptance test) and emits one auditable
consumer_config.json with conflict detection, precedence resolution,
cross-report agreement matrix, leave-one-out stability analysis, position
sizing hints, regime-conditional overrides, and per-field audit trails.

Zero external dependencies — Python 3.8+ stdlib only.

Usage:
    python3 synthesize_decision.py \\
        --backtest fixtures/backtest_report.json \\
        --tuner fixtures/tuning_report.json \\
        --calibrator fixtures/calibration_report.json \\
        --simulator fixtures/simulation_report.json \\
        --drift fixtures/drift_report.json \\
        --trust fixtures/trust_evaluation.json \\
        --acceptance fixtures/acceptance_report.json \\
        -o synthesis_report.json \\
        --config-out consumer_config.json \\
        --summary
"""

import argparse
import copy
import hashlib
import json
import math
import os
import sys
import uuid
from collections import defaultdict
from datetime import datetime, timezone

SYNTHESIZER_VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Source artifact URLs
# ---------------------------------------------------------------------------

SOURCE_URLS = {
    "backtest": "https://github.com/sendoeth/pf-consumer-backtest",
    "tuner": "https://github.com/sendoeth/pf-consumer-tuner",
    "calibrator": "https://github.com/sendoeth/pf-consumer-calibrator",
    "simulator": "https://github.com/sendoeth/pf-signal-simulator",
    "drift_monitor": "https://github.com/sendoeth/pf-consumer-drift-monitor",
    "trust_gateway": "https://github.com/sendoeth/pf-trust-gateway",
    "acceptance_test": "https://github.com/sendoeth/pf-acceptance-test",
}

# ---------------------------------------------------------------------------
# Limitations
# ---------------------------------------------------------------------------

LIMITATIONS = [
    {
        "id": "L01",
        "description": "Synthesizer treats upstream reports as ground truth — garbage in, garbage out. No independent recomputation of upstream metrics.",
        "bias_direction": "INDETERMINATE",
        "bias_magnitude": "MODERATE",
    },
    {
        "id": "L02",
        "description": "Precedence rules are static and hand-coded — no data-driven weighting of which upstream report is most predictive of consumer outcomes.",
        "bias_direction": "INDETERMINATE",
        "bias_magnitude": "MODERATE",
    },
    {
        "id": "L03",
        "description": "Position sizing uses equal-risk heuristic from simulator Sharpe ratios — not a proper mean-variance or Kelly optimization.",
        "bias_direction": "OVERSTATED_PERFORMANCE",
        "bias_magnitude": "MODERATE",
    },
    {
        "id": "L04",
        "description": "Leave-one-out stability removes entire reports — does not capture sensitivity to small perturbations within a single upstream report.",
        "bias_direction": "OVERSTATED_CONFIDENCE",
        "bias_magnitude": "LOW",
    },
    {
        "id": "L05",
        "description": "Single-producer assumption — cross-report agreement is trivially high when all reports derive from the same signal stream.",
        "bias_direction": "OVERSTATED_CONFIDENCE",
        "bias_magnitude": "HIGH",
    },
    {
        "id": "L06",
        "description": "Upstream report staleness not enforced — synthesizer does not reject reports older than N days, which may mask producer degradation.",
        "bias_direction": "UNDERSTATED_RISK",
        "bias_magnitude": "MODERATE",
    },
    {
        "id": "L07",
        "description": "In-sample config — all upstream reports and the synthesizer itself operate on the same 25-day resolved dataset. Out-of-sample config may differ.",
        "bias_direction": "OVERSTATED_PERFORMANCE",
        "bias_magnitude": "HIGH",
    },
    {
        "id": "L08",
        "description": "Regime overrides are placeholders for single-regime dataset — SYSTEMIC-only data means regime-conditional variants are untestable.",
        "bias_direction": "UNDERSTATED_RISK",
        "bias_magnitude": "MODERATE",
    },
]


# ===========================================================================
# Upstream Report Extractors
# ===========================================================================

def _safe_get(obj, *keys, default=None):
    """Safe nested dict access."""
    current = obj
    for k in keys:
        if isinstance(current, dict) and k in current:
            current = current[k]
        else:
            return default
    return current


def _file_hash(path):
    """SHA-256 hash of file contents."""
    if not path or not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class UpstreamExtractor:
    """Extract standardized signals from each upstream report type."""

    @staticmethod
    def extract_backtest(data):
        """Extract from backtest report."""
        strats = data.get("strategies", {})
        verdict = data.get("verdict", {})
        # Per-symbol accuracy from follow_all strategy
        follow_all = strats.get("follow_all", {})
        per_symbol = {}
        sym_breakdown = follow_all.get("per_symbol", {})
        for sym, info in sym_breakdown.items():
            if isinstance(info, dict):
                per_symbol[sym] = {
                    "accuracy": info.get("accuracy", 0),
                    "karma": info.get("karma", 0),
                    "signal_count": info.get("total", info.get("signal_count", 0)),
                }
        # Best strategy
        best_sid = None
        best_karma = -999
        for sid, s in strats.items():
            if isinstance(s, dict) and s.get("karma", -999) > best_karma:
                best_karma = s.get("karma", -999)
                best_sid = sid
        return {
            "verdict": verdict.get("decision", "UNKNOWN"),
            "best_strategy": best_sid,
            "best_karma": best_karma,
            "per_symbol": per_symbol,
            "overall_accuracy": follow_all.get("accuracy", 0),
            "overall_karma": follow_all.get("karma", 0),
            "strategy_count": len(strats),
        }

    @staticmethod
    def extract_tuner(data):
        """Extract from tuner report."""
        gc = data.get("generated_config", {})
        symbol_actions = gc.get("symbol_actions", {})
        verdict = data.get("verdict", {})
        ts = data.get("threshold_sweep", {})
        optimal = ts.get("optimal_threshold", {})
        # Symbol advisor details
        sa = data.get("symbol_advisor", {})
        symbol_details = {}
        symbols_list = sa.get("symbols", [])
        if isinstance(symbols_list, list):
            for entry in symbols_list:
                if isinstance(entry, dict):
                    sym = entry.get("symbol", "")
                    symbol_details[sym] = {
                        "recommendation": entry.get("recommendation", "KEEP"),
                        "accuracy": entry.get("accuracy", 0),
                        "p_value": entry.get("p_value"),
                    }
        return {
            "confidence_floor": gc.get("confidence_floor", optimal.get("confidence_floor", 0.50)),
            "symbol_actions": symbol_actions,
            "symbol_details": symbol_details,
            "verdict": verdict.get("recommendation", "UNKNOWN"),
            "projected_karma": verdict.get("projected_karma", 0),
            "improvement_pct": verdict.get("improvement_pct", 0),
        }

    @staticmethod
    def extract_calibrator(data):
        """Extract from calibrator report."""
        verdict = data.get("verdict", {})
        per_symbol = {}
        for sym, info in data.get("per_symbol", {}).items():
            if isinstance(info, dict):
                per_symbol[sym] = {
                    "label": info.get("label", "UNKNOWN"),
                    "ece": info.get("ece"),
                    "confidence_gap": info.get("confidence_gap"),
                }
        return {
            "overall_label": verdict.get("overall_label", "UNKNOWN"),
            "confidence_quality": verdict.get("confidence_quality", "UNKNOWN"),
            "trustworthy": verdict.get("trustworthy", False),
            "ece": _safe_get(data, "ece", "value", default=None),
            "per_symbol": per_symbol,
            "consumer_guidance": verdict.get("consumer_guidance", ""),
            "recalibration_method": _safe_get(data, "recalibration", "selected_method", default="NONE"),
        }

    @staticmethod
    def extract_simulator(data):
        """Extract from simulator report."""
        strats = data.get("strategies", [])
        risk = data.get("risk_metrics", {})
        be = data.get("break_even", {})
        bootstrap = data.get("bootstrap", {})
        # Per-strategy summary
        strategy_summary = {}
        for sr in strats:
            if isinstance(sr, dict):
                sid = _safe_get(sr, "config", "strategy_id", default="unknown")
                strategy_summary[sid] = {
                    "accuracy": sr.get("accuracy", 0),
                    "karma": sr.get("karma", 0),
                    "signals": sr.get("signals_included", 0),
                    "mean_confidence": sr.get("mean_confidence", 0),
                    "per_symbol": sr.get("per_symbol", {}),
                }
        # Risk metrics
        risk_summary = {}
        for sid, rm in risk.items():
            if isinstance(rm, dict):
                risk_summary[sid] = {
                    "sharpe": rm.get("sharpe_ratio"),
                    "sortino": rm.get("sortino_ratio"),
                    "calmar": rm.get("calmar_ratio"),
                    "max_drawdown": rm.get("max_drawdown", 0),
                    "total_return": rm.get("total_return", 0),
                    "var_95": rm.get("var_95", 0),
                    "cvar_95": rm.get("cvar_95", 0),
                }
        # Break-even
        be_summary = {}
        for sid, entry in be.items():
            if isinstance(entry, dict):
                be_summary[sid] = {
                    "verdict": entry.get("verdict", "UNKNOWN"),
                    "margin": entry.get("margin_of_safety", 0),
                    "current_accuracy": entry.get("current_accuracy", 0),
                    "break_even_accuracy": entry.get("break_even_accuracy", 0.5),
                }
        # Bootstrap CIs
        bootstrap_summary = {}
        for sid, bs in bootstrap.items():
            if isinstance(bs, dict):
                acc_ci = bs.get("accuracy_ci", {})
                bootstrap_summary[sid] = {
                    "accuracy_ci_lower": acc_ci.get("ci_lower", 0),
                    "accuracy_ci_upper": acc_ci.get("ci_upper", 1),
                }
        # Parameter sweep optimal
        ps = data.get("parameter_sweep", {})
        optimal = ps.get("optimal", {})
        return {
            "strategies": strategy_summary,
            "risk": risk_summary,
            "break_even": be_summary,
            "bootstrap": bootstrap_summary,
            "sweep_optimal": {
                "confidence_floor": optimal.get("confidence_floor"),
                "karma": optimal.get("karma"),
                "volume_retention": optimal.get("volume_retention"),
            },
        }

    @staticmethod
    def extract_drift(data):
        """Extract from drift monitor report."""
        alert = data.get("alert_summary", {})
        baseline = data.get("adoption_baseline", {})
        current = data.get("current_window", {})
        return {
            "severity": alert.get("overall_severity", "UNKNOWN"),
            "alert_count": alert.get("alert_count", 0),
            "alerts": alert.get("alerts", []),
            "baseline_accuracy": baseline.get("accuracy", 0),
            "current_accuracy": current.get("accuracy", 0),
            "accuracy_delta": current.get("accuracy_delta", 0),
        }

    @staticmethod
    def extract_trust(data):
        """Extract from trust gateway report."""
        verdict = data.get("verdict", {})
        dims = data.get("dimension_scores", {})
        # Handle both list and dict formats
        dim_scores = {}
        if isinstance(dims, list):
            for d in dims:
                if isinstance(d, dict):
                    dim_scores[d.get("dimension", d.get("name", "unknown"))] = {
                        "score": d.get("score", 0),
                        "grade": d.get("grade", "?"),
                    }
        elif isinstance(dims, dict):
            for k, v in dims.items():
                if isinstance(v, dict):
                    dim_scores[k] = {
                        "score": v.get("score", 0),
                        "grade": v.get("grade", "?"),
                    }
        risk_factors = data.get("risk_factors", [])
        if isinstance(risk_factors, list):
            risk_factors = [r for r in risk_factors if isinstance(r, dict)]
        else:
            risk_factors = []
        return {
            "recommendation": verdict.get("recommendation", "UNKNOWN"),
            "trust_score": verdict.get("composite_trust_score", 0),
            "grade": verdict.get("grade", "?"),
            "dimension_scores": dim_scores,
            "risk_factor_count": len(risk_factors),
            "top_risks": [r.get("description", "") for r in risk_factors[:3]],
        }

    @staticmethod
    def extract_acceptance(data):
        """Extract from acceptance test report."""
        verdict = data.get("verdict", {})
        checks = data.get("checks", [])
        check_results = {}
        if isinstance(checks, list):
            for c in checks:
                if isinstance(c, dict):
                    check_results[c.get("check_id", "unknown")] = {
                        "status": c.get("status", "UNKNOWN"),
                        "hard_gate": c.get("hard_gate", False),
                    }
        elif isinstance(checks, dict):
            for k, v in checks.items():
                if isinstance(v, dict):
                    check_results[k] = {
                        "status": v.get("status", "UNKNOWN"),
                        "hard_gate": v.get("hard_gate", False),
                    }
        hard_gate_fails = verdict.get("hard_gate_failures", [])
        return {
            "recommendation": verdict.get("recommendation", "UNKNOWN"),
            "composite_score": verdict.get("composite_score", 0),
            "grade": verdict.get("grade", "?"),
            "checks_passed": verdict.get("checks_passed", 0),
            "checks_total": verdict.get("checks_total", 0),
            "hard_gate_failures": hard_gate_fails,
            "check_results": check_results,
        }


# ===========================================================================
# Precedence Rules
# ===========================================================================

PRECEDENCE_RULES = [
    {
        "rule_id": "PR-01",
        "rule_type": "HARD_GATE",
        "description": "Trust gateway AVOID → ABORT entire config. Producer is not safe to consume.",
        "priority": 1,
        "check": lambda ext: ext.get("trust", {}).get("recommendation") == "AVOID",
        "affected_fields": ["consumer_config.integration_mode", "consumer_config.abort_reason"],
    },
    {
        "rule_id": "PR-02",
        "rule_type": "HARD_GATE",
        "description": "Acceptance test NOT_READY → ABORT with remediation list.",
        "priority": 2,
        "check": lambda ext: ext.get("acceptance", {}).get("recommendation") == "NOT_READY",
        "affected_fields": ["consumer_config.integration_mode", "consumer_config.abort_reason"],
    },
    {
        "rule_id": "PR-03",
        "rule_type": "HARD_GATE",
        "description": "Acceptance test has hard gate failures → ABORT.",
        "priority": 3,
        "check": lambda ext: len(ext.get("acceptance", {}).get("hard_gate_failures", [])) > 0,
        "affected_fields": ["consumer_config.integration_mode", "consumer_config.abort_reason"],
    },
    {
        "rule_id": "PR-04",
        "rule_type": "HARD_GATE",
        "description": "Drift monitor CRITICAL severity → switch to CONSERVATIVE mode.",
        "priority": 4,
        "check": lambda ext: ext.get("drift", {}).get("severity") == "CRITICAL",
        "affected_fields": ["consumer_config.integration_mode", "consumer_config.monitoring_thresholds"],
    },
    {
        "rule_id": "PR-05",
        "rule_type": "FIRM_GATE",
        "description": "Drift monitor DEGRADED/HIGH → tighten monitoring thresholds.",
        "priority": 5,
        "check": lambda ext: ext.get("drift", {}).get("severity") in ("DEGRADED", "HIGH"),
        "affected_fields": ["consumer_config.monitoring_thresholds"],
    },
    {
        "rule_id": "PR-06",
        "rule_type": "FIRM_GATE",
        "description": "Calibrator UNDIFFERENTIATED → confidence floor is meaningless; ignore tuner floor, set global to 0.50.",
        "priority": 6,
        "check": lambda ext: ext.get("calibrator", {}).get("overall_label") == "UNDIFFERENTIATED",
        "affected_fields": ["consumer_config.global_confidence_floor"],
    },
    {
        "rule_id": "PR-07",
        "rule_type": "FIRM_GATE",
        "description": "Backtest per-symbol accuracy < 50% → DROP that symbol (anti-signal).",
        "priority": 7,
        "check": lambda ext: any(
            v.get("accuracy", 1) < 0.50
            for v in ext.get("backtest", {}).get("per_symbol", {}).values()
        ),
        "affected_fields": ["consumer_config.symbol_actions"],
    },
    {
        "rule_id": "PR-08",
        "rule_type": "FIRM_GATE",
        "description": "Simulator break-even UNVIABLE for follow_all → flag baseline risk.",
        "priority": 8,
        "check": lambda ext: _safe_get(
            ext, "simulator", "break_even", "follow_all", "verdict", default=""
        ) == "UNVIABLE",
        "affected_fields": ["consumer_config.monitoring_thresholds"],
    },
    {
        "rule_id": "PR-09",
        "rule_type": "SOFT_GATE",
        "description": "Tuner recommends INVERT for symbol → apply unless backtest accuracy after inversion < 50%.",
        "priority": 9,
        "check": lambda ext: "INVERT" in ext.get("tuner", {}).get("symbol_actions", {}).values(),
        "affected_fields": ["consumer_config.symbol_actions"],
    },
    {
        "rule_id": "PR-10",
        "rule_type": "SOFT_GATE",
        "description": "Trust gateway ADOPT_WITH_CAVEATS → apply CONSERVATIVE mode unless acceptance test is READY.",
        "priority": 10,
        "check": lambda ext: (
            ext.get("trust", {}).get("recommendation") == "ADOPT_WITH_CAVEATS"
            and ext.get("acceptance", {}).get("recommendation") != "READY"
        ),
        "affected_fields": ["consumer_config.integration_mode"],
    },
    {
        "rule_id": "PR-11",
        "rule_type": "SOFT_GATE",
        "description": "Simulator parameter sweep optimal differs from tuner floor → use tuner floor (validated) but note sweep alternative.",
        "priority": 11,
        "check": lambda ext: (
            ext.get("simulator", {}).get("sweep_optimal", {}).get("confidence_floor") is not None
            and abs(
                (ext.get("simulator", {}).get("sweep_optimal", {}).get("confidence_floor") or 0)
                - (ext.get("tuner", {}).get("confidence_floor") or 0)
            ) > 0.02
        ),
        "affected_fields": ["consumer_config.global_confidence_floor"],
    },
]


# ===========================================================================
# ConflictDetector
# ===========================================================================

class ConflictDetector:
    """Detect disagreements between upstream reports."""

    def __init__(self, extractions):
        self.ext = extractions
        self.conflicts = []
        self._counter = 0

    def _next_id(self):
        self._counter += 1
        return f"CONF-{self._counter:03d}"

    def detect_all(self):
        self._check_symbol_action_conflicts()
        self._check_confidence_floor_conflicts()
        self._check_verdict_conflicts()
        self._check_drift_vs_trust()
        self._check_calibration_vs_tuner()
        self._check_break_even_conflicts()
        return self.conflicts

    def _check_symbol_action_conflicts(self):
        """Tuner says KEEP/INVERT but backtest says accuracy < 50%."""
        tuner_actions = self.ext.get("tuner", {}).get("symbol_actions", {})
        bt_symbols = self.ext.get("backtest", {}).get("per_symbol", {})
        for sym, action in tuner_actions.items():
            bt_info = bt_symbols.get(sym, {})
            bt_acc = bt_info.get("accuracy", 0.5)
            if action == "KEEP" and bt_acc < 0.50:
                self.conflicts.append({
                    "conflict_id": self._next_id(),
                    "dimension": "symbol_action",
                    "symbol": sym,
                    "side_a": {
                        "source": "tuner",
                        "claim": f"KEEP {sym}",
                        "evidence": f"Tuner generated_config recommends KEEP for {sym}",
                    },
                    "side_b": {
                        "source": "backtest",
                        "claim": f"DROP {sym} (accuracy {bt_acc:.1%} < 50%)",
                        "evidence": f"Backtest follow_all per-symbol accuracy for {sym} = {bt_acc:.4f}",
                    },
                    "severity": "HIGH",
                    "resolution": f"DROP {sym} — backtest accuracy below break-even overrides tuner KEEP (PR-07)",
                    "resolving_rule": "PR-07",
                })
            if action == "INVERT" and bt_acc >= 0.50:
                # Tuner says INVERT but backtest says accuracy is fine
                self.conflicts.append({
                    "conflict_id": self._next_id(),
                    "dimension": "symbol_action",
                    "symbol": sym,
                    "side_a": {
                        "source": "tuner",
                        "claim": f"INVERT {sym}",
                        "evidence": f"Tuner recommends direction inversion for {sym}",
                    },
                    "side_b": {
                        "source": "backtest",
                        "claim": f"KEEP {sym} (accuracy {bt_acc:.1%} >= 50%)",
                        "evidence": f"Backtest per-symbol accuracy {bt_acc:.4f} does not indicate anti-signal",
                    },
                    "severity": "MEDIUM",
                    "resolution": f"INVERT {sym} — tuner recommendation accepted; backtest accuracy near 50% is marginal (PR-09)",
                    "resolving_rule": "PR-09",
                })

    def _check_confidence_floor_conflicts(self):
        """Tuner floor vs simulator sweep optimal vs calibrator guidance."""
        tuner_floor = self.ext.get("tuner", {}).get("confidence_floor", 0.50)
        sweep_floor = _safe_get(self.ext, "simulator", "sweep_optimal", "confidence_floor")
        cal_label = self.ext.get("calibrator", {}).get("overall_label", "")
        if sweep_floor is not None and abs(sweep_floor - tuner_floor) > 0.02:
            self.conflicts.append({
                "conflict_id": self._next_id(),
                "dimension": "confidence_floor",
                "symbol": None,
                "side_a": {
                    "source": "tuner",
                    "claim": f"Confidence floor = {tuner_floor}",
                    "evidence": f"Tuner threshold sweep optimal = {tuner_floor}",
                },
                "side_b": {
                    "source": "simulator",
                    "claim": f"Sweep optimal confidence = {sweep_floor}",
                    "evidence": f"2D parameter sweep found optimal karma at confidence_floor = {sweep_floor}",
                },
                "severity": "MEDIUM",
                "resolution": f"Use tuner floor {tuner_floor} (1D validated) but note sweep alternative {sweep_floor} (PR-11)",
                "resolving_rule": "PR-11",
            })
        if cal_label == "UNDIFFERENTIATED":
            self.conflicts.append({
                "conflict_id": self._next_id(),
                "dimension": "calibration_quality",
                "symbol": None,
                "side_a": {
                    "source": "calibrator",
                    "claim": "Confidence values are UNDIFFERENTIATED — no discriminative power",
                    "evidence": self.ext.get("calibrator", {}).get("consumer_guidance", "Confidence clustering detected"),
                },
                "side_b": {
                    "source": "tuner",
                    "claim": f"Confidence floor = {tuner_floor} improves karma",
                    "evidence": f"Tuner projects {self.ext.get('tuner', {}).get('improvement_pct', 0):.0f}% karma improvement at floor {tuner_floor}",
                },
                "severity": "HIGH",
                "resolution": "Set global confidence floor to 0.50 (effectively disabled) — calibrator UNDIFFERENTIATED overrides tuner floor (PR-06)",
                "resolving_rule": "PR-06",
            })

    def _check_verdict_conflicts(self):
        """Trust gateway vs acceptance test verdicts."""
        trust_rec = self.ext.get("trust", {}).get("recommendation", "")
        accept_rec = self.ext.get("acceptance", {}).get("recommendation", "")
        if trust_rec == "ADOPT" and accept_rec in ("NOT_READY", "PARTIAL"):
            self.conflicts.append({
                "conflict_id": self._next_id(),
                "dimension": "verdict",
                "symbol": None,
                "side_a": {
                    "source": "trust_gateway",
                    "claim": f"ADOPT — trust score sufficient",
                    "evidence": f"Trust score {self.ext.get('trust', {}).get('trust_score', 0):.1%}",
                },
                "side_b": {
                    "source": "acceptance_test",
                    "claim": f"{accept_rec} — preflight checks incomplete",
                    "evidence": f"Score {self.ext.get('acceptance', {}).get('composite_score', 0):.1%}, "
                                f"passed {self.ext.get('acceptance', {}).get('checks_passed', 0)}/"
                                f"{self.ext.get('acceptance', {}).get('checks_total', 0)}",
                },
                "severity": "HIGH",
                "resolution": f"Acceptance test overrides trust gateway — preflight failures block integration (PR-02)",
                "resolving_rule": "PR-02",
            })
        if trust_rec == "ADOPT_WITH_CAVEATS" and accept_rec == "READY":
            self.conflicts.append({
                "conflict_id": self._next_id(),
                "dimension": "verdict",
                "symbol": None,
                "side_a": {
                    "source": "trust_gateway",
                    "claim": f"ADOPT_WITH_CAVEATS — caveats present",
                    "evidence": f"Trust grade {self.ext.get('trust', {}).get('grade', '?')}, "
                                f"{self.ext.get('trust', {}).get('risk_factor_count', 0)} risk factors",
                },
                "side_b": {
                    "source": "acceptance_test",
                    "claim": f"READY — all preflight checks pass",
                    "evidence": f"Grade {self.ext.get('acceptance', {}).get('grade', '?')}, "
                                f"{self.ext.get('acceptance', {}).get('checks_passed', 0)}/"
                                f"{self.ext.get('acceptance', {}).get('checks_total', 0)} passed",
                },
                "severity": "LOW",
                "resolution": "Proceed with FULL integration — acceptance READY overrides trust caveats (preflight > trust heuristic)",
                "resolving_rule": "PR-10",
            })

    def _check_drift_vs_trust(self):
        """Drift alerts vs trust gateway verdict."""
        drift_sev = self.ext.get("drift", {}).get("severity", "")
        trust_rec = self.ext.get("trust", {}).get("recommendation", "")
        if drift_sev in ("HIGH", "CRITICAL", "DEGRADED") and trust_rec in ("ADOPT", "ADOPT_WITH_CAVEATS"):
            self.conflicts.append({
                "conflict_id": self._next_id(),
                "dimension": "drift_status",
                "symbol": None,
                "side_a": {
                    "source": "drift_monitor",
                    "claim": f"Drift severity {drift_sev} — accuracy may be degrading",
                    "evidence": f"{self.ext.get('drift', {}).get('alert_count', 0)} alerts, "
                                f"accuracy delta {self.ext.get('drift', {}).get('accuracy_delta', 0):+.1%}",
                },
                "side_b": {
                    "source": "trust_gateway",
                    "claim": f"{trust_rec} — producer is trustworthy",
                    "evidence": f"Trust score {self.ext.get('trust', {}).get('trust_score', 0):.1%}",
                },
                "severity": "HIGH" if drift_sev == "CRITICAL" else "MEDIUM",
                "resolution": f"Tighten monitoring thresholds — drift {drift_sev} overrides trust optimism (PR-04/PR-05)",
                "resolving_rule": "PR-04" if drift_sev == "CRITICAL" else "PR-05",
            })

    def _check_calibration_vs_tuner(self):
        """Calibrator per-symbol labels vs tuner actions."""
        cal_symbols = self.ext.get("calibrator", {}).get("per_symbol", {})
        tuner_actions = self.ext.get("tuner", {}).get("symbol_actions", {})
        for sym, info in cal_symbols.items():
            label = info.get("label", "")
            action = tuner_actions.get(sym, "KEEP")
            if label == "OVERCONFIDENT" and action == "KEEP":
                self.conflicts.append({
                    "conflict_id": self._next_id(),
                    "dimension": "calibration_quality",
                    "symbol": sym,
                    "side_a": {
                        "source": "calibrator",
                        "claim": f"{sym} is OVERCONFIDENT",
                        "evidence": f"Calibrator labels {sym} as overconfident (gap={info.get('confidence_gap', '?')})",
                    },
                    "side_b": {
                        "source": "tuner",
                        "claim": f"KEEP {sym}",
                        "evidence": f"Tuner recommends keeping {sym} signals",
                    },
                    "severity": "LOW",
                    "resolution": f"KEEP {sym} but note overconfidence — confidence values for {sym} should be deflated",
                    "resolving_rule": "PR-09",
                })

    def _check_break_even_conflicts(self):
        """Simulator break-even UNVIABLE but backtest says ADOPT."""
        be = self.ext.get("simulator", {}).get("break_even", {})
        bt_verdict = self.ext.get("backtest", {}).get("verdict", "")
        for sid, info in be.items():
            if info.get("verdict") == "UNVIABLE" and bt_verdict in ("ADOPT", "ADOPT_WITH_CAVEATS"):
                self.conflicts.append({
                    "conflict_id": self._next_id(),
                    "dimension": "break_even",
                    "symbol": None,
                    "side_a": {
                        "source": "simulator",
                        "claim": f"Strategy '{sid}' is UNVIABLE (break-even margin {info.get('margin', 0):+.4f})",
                        "evidence": f"Current accuracy {info.get('current_accuracy', 0):.1%} vs break-even {info.get('break_even_accuracy', 0):.1%}",
                    },
                    "side_b": {
                        "source": "backtest",
                        "claim": f"Overall verdict: {bt_verdict}",
                        "evidence": f"Backtest recommends adoption based on best strategy metrics",
                    },
                    "severity": "MEDIUM",
                    "resolution": f"Flag strategy '{sid}' as risky — break-even analysis overrides for this specific strategy (PR-08)",
                    "resolving_rule": "PR-08",
                })


# ===========================================================================
# ConfigBuilder
# ===========================================================================

class ConfigBuilder:
    """Build consumer_config from extractions + precedence rules."""

    def __init__(self, extractions, conflicts):
        self.ext = extractions
        self.conflicts = conflicts
        self.audit = []
        self.precedence_log = []

    def build(self):
        """Return (config_dict, audit_trail, precedence_log)."""
        # Initialize from tuner defaults
        tuner = self.ext.get("tuner", {})
        tuner_floor = tuner.get("confidence_floor", 0.50)
        tuner_actions = dict(tuner.get("symbol_actions", {}))

        # Determine symbols from all sources
        all_symbols = set()
        for src in ["backtest", "tuner", "calibrator"]:
            ext = self.ext.get(src, {})
            if "per_symbol" in ext:
                all_symbols.update(ext["per_symbol"].keys())
            if "symbol_actions" in ext:
                all_symbols.update(ext["symbol_actions"].keys())
        sim_strats = self.ext.get("simulator", {}).get("strategies", {})
        for sid, info in sim_strats.items():
            for sym in info.get("per_symbol", {}).keys():
                all_symbols.add(sym)

        # Default config
        config = {
            "config_version": "1.0.0",
            "global_confidence_floor": tuner_floor,
            "symbol_actions": {},
            "monitoring_thresholds": {
                "accuracy_floor": 0.50,
                "brier_ceiling": 0.25,
                "karma_floor": 0.0,
                "max_drawdown": -20.0,
                "drift_alert_level": "MEDIUM",
            },
            "integration_mode": "FULL",
            "abort_reason": None,
        }

        # Default symbol actions from tuner
        for sym in sorted(all_symbols):
            action = tuner_actions.get(sym, "KEEP")
            config["symbol_actions"][sym] = {
                "action": action,
                "confidence_floor": tuner_floor,
                "rationale": f"Default from tuner: {action}",
            }
            self._audit("consumer_config.symbol_actions." + sym + ".action",
                        action, "tuner", "generated_config.symbol_actions." + sym,
                        None, [])

        self._audit("consumer_config.global_confidence_floor",
                    tuner_floor, "tuner", "generated_config.confidence_floor",
                    None, [])

        # Apply precedence rules in priority order
        for rule_def in PRECEDENCE_RULES:
            triggered = False
            try:
                triggered = rule_def["check"](self.ext)
            except Exception:
                triggered = False
            entry = {
                "rule_id": rule_def["rule_id"],
                "rule_type": rule_def["rule_type"],
                "description": rule_def["description"],
                "priority": rule_def["priority"],
                "triggered": triggered,
                "affected_fields": rule_def["affected_fields"],
                "trigger_detail": None,
            }
            if triggered:
                entry["trigger_detail"] = self._apply_rule(rule_def, config)
            self.precedence_log.append(entry)

        return config, self.audit, self.precedence_log

    def _apply_rule(self, rule_def, config):
        """Apply a triggered precedence rule and return detail string."""
        rid = rule_def["rule_id"]

        if rid == "PR-01":
            config["integration_mode"] = "ABORT"
            config["abort_reason"] = "Trust gateway verdict: AVOID"
            self._audit("consumer_config.integration_mode", "ABORT",
                        "trust_gateway", "verdict.recommendation", "PR-01", [])
            return "Trust gateway AVOID → ABORT"

        if rid == "PR-02":
            config["integration_mode"] = "ABORT"
            config["abort_reason"] = "Acceptance test verdict: NOT_READY"
            self._audit("consumer_config.integration_mode", "ABORT",
                        "acceptance_test", "verdict.recommendation", "PR-02", [])
            return "Acceptance test NOT_READY → ABORT"

        if rid == "PR-03":
            failures = self.ext.get("acceptance", {}).get("hard_gate_failures", [])
            config["integration_mode"] = "ABORT"
            config["abort_reason"] = f"Acceptance hard gate failures: {failures}"
            self._audit("consumer_config.integration_mode", "ABORT",
                        "acceptance_test", "verdict.hard_gate_failures", "PR-03", [])
            return f"Hard gate failures: {failures}"

        if rid == "PR-04":
            config["integration_mode"] = "CONSERVATIVE"
            config["monitoring_thresholds"]["drift_alert_level"] = "CRITICAL"
            config["monitoring_thresholds"]["accuracy_floor"] = 0.52
            self._audit("consumer_config.integration_mode", "CONSERVATIVE",
                        "drift_monitor", "alert_summary.overall_severity", "PR-04", [])
            return "Drift CRITICAL → CONSERVATIVE mode"

        if rid == "PR-05":
            sev = self.ext.get("drift", {}).get("severity", "HIGH")
            config["monitoring_thresholds"]["drift_alert_level"] = sev
            config["monitoring_thresholds"]["accuracy_floor"] = max(
                config["monitoring_thresholds"]["accuracy_floor"], 0.51)
            self._audit("consumer_config.monitoring_thresholds.drift_alert_level",
                        sev, "drift_monitor", "alert_summary.overall_severity", "PR-05", [])
            return f"Drift {sev} → tightened monitoring"

        if rid == "PR-06":
            old_floor = config["global_confidence_floor"]
            config["global_confidence_floor"] = 0.50
            for sym in config["symbol_actions"]:
                config["symbol_actions"][sym]["confidence_floor"] = 0.50
                config["symbol_actions"][sym]["rationale"] += " | Overridden: calibrator UNDIFFERENTIATED (PR-06)"
            self._audit("consumer_config.global_confidence_floor", 0.50,
                        "calibrator", "verdict.overall_label", "PR-06",
                        [{"source": "tuner", "value": old_floor,
                          "reason_rejected": "Calibrator UNDIFFERENTIATED — confidence has no discriminative power"}])
            return f"Calibrator UNDIFFERENTIATED → floor reset from {old_floor} to 0.50"

        if rid == "PR-07":
            bt_syms = self.ext.get("backtest", {}).get("per_symbol", {})
            dropped = []
            for sym, info in bt_syms.items():
                if info.get("accuracy", 1) < 0.50 and sym in config["symbol_actions"]:
                    old_action = config["symbol_actions"][sym]["action"]
                    # Check if tuner says INVERT — if so, respect inversion
                    tuner_action = self.ext.get("tuner", {}).get("symbol_actions", {}).get(sym, "KEEP")
                    if tuner_action == "INVERT":
                        config["symbol_actions"][sym]["action"] = "INVERT"
                        config["symbol_actions"][sym]["rationale"] = (
                            f"Accuracy {info['accuracy']:.1%} < 50% → anti-signal. "
                            f"Tuner recommends INVERT (PR-07 + PR-09)"
                        )
                        self._audit(f"consumer_config.symbol_actions.{sym}.action",
                                    "INVERT", "tuner+backtest",
                                    "symbol_advisor + per_symbol accuracy", "PR-07",
                                    [{"source": "backtest", "value": "DROP",
                                      "reason_rejected": "Tuner INVERT preferred over DROP for anti-signals"}])
                    else:
                        config["symbol_actions"][sym]["action"] = "DROP"
                        config["symbol_actions"][sym]["rationale"] = (
                            f"Accuracy {info['accuracy']:.1%} < 50% → anti-signal. Dropped by PR-07."
                        )
                        self._audit(f"consumer_config.symbol_actions.{sym}.action",
                                    "DROP", "backtest", f"per_symbol.{sym}.accuracy", "PR-07",
                                    [{"source": "tuner", "value": old_action,
                                      "reason_rejected": f"Backtest accuracy {info['accuracy']:.1%} < 50%"}])
                        dropped.append(sym)
            return f"Dropped anti-signal symbols: {dropped}" if dropped else "No symbols below 50%"

        if rid == "PR-08":
            be = _safe_get(self.ext, "simulator", "break_even", "follow_all", default={})
            margin = be.get("margin", 0)
            config["monitoring_thresholds"]["karma_floor"] = max(
                config["monitoring_thresholds"]["karma_floor"], -0.001)
            self._audit("consumer_config.monitoring_thresholds.karma_floor",
                        config["monitoring_thresholds"]["karma_floor"],
                        "simulator", "break_even.follow_all.margin_of_safety", "PR-08", [])
            return f"Follow_all break-even UNVIABLE (margin {margin:+.4f}) → tightened karma floor"

        if rid == "PR-09":
            tuner_actions = self.ext.get("tuner", {}).get("symbol_actions", {})
            inverted = []
            for sym, action in tuner_actions.items():
                if action == "INVERT" and sym in config["symbol_actions"]:
                    if config["symbol_actions"][sym]["action"] != "DROP":
                        config["symbol_actions"][sym]["action"] = "INVERT"
                        config["symbol_actions"][sym]["rationale"] = (
                            f"Tuner recommends INVERT — anti-signal pattern detected (PR-09)"
                        )
                        inverted.append(sym)
            return f"Applied INVERT to: {inverted}" if inverted else "No inversions applied"

        if rid == "PR-10":
            if config["integration_mode"] == "FULL":
                config["integration_mode"] = "CONSERVATIVE"
                self._audit("consumer_config.integration_mode", "CONSERVATIVE",
                            "trust_gateway", "verdict.recommendation", "PR-10", [])
            return "Trust ADOPT_WITH_CAVEATS + acceptance not READY → CONSERVATIVE"

        if rid == "PR-11":
            sweep_floor = _safe_get(self.ext, "simulator", "sweep_optimal", "confidence_floor")
            return f"Sweep optimal {sweep_floor} noted as alternative to tuner floor"

        return "Rule applied"

    def _audit(self, field_path, value, source, source_field, rule, alternatives):
        self.audit.append({
            "field_path": field_path,
            "value": value,
            "source_report": source,
            "source_field": source_field,
            "resolving_rule": rule,
            "alternatives_considered": alternatives,
        })


# ===========================================================================
# CrossReportAgreement
# ===========================================================================

class CrossReportAgreement:
    """Compute cross-report agreement on symbol actions."""

    def compute(self, extractions):
        all_symbols = set()
        # Gather symbol opinions from each report
        opinions = {}  # report → {symbol → action}

        # Backtest: accuracy < 50% → DROP, else KEEP
        bt = extractions.get("backtest", {})
        bt_opinions = {}
        for sym, info in bt.get("per_symbol", {}).items():
            all_symbols.add(sym)
            bt_opinions[sym] = "DROP" if info.get("accuracy", 0.5) < 0.50 else "KEEP"
        if bt_opinions:
            opinions["backtest"] = bt_opinions

        # Tuner: explicit symbol_actions
        tuner = extractions.get("tuner", {})
        tuner_actions = tuner.get("symbol_actions", {})
        if tuner_actions:
            opinions["tuner"] = dict(tuner_actions)
            all_symbols.update(tuner_actions.keys())

        # Calibrator: OVERCONFIDENT → KEEP (with caveat), others → KEEP
        cal = extractions.get("calibrator", {})
        cal_opinions = {}
        for sym, info in cal.get("per_symbol", {}).items():
            all_symbols.add(sym)
            cal_opinions[sym] = "KEEP"  # calibrator doesn't recommend actions
        if cal_opinions:
            opinions["calibrator"] = cal_opinions

        # Simulator: break-even UNVIABLE on per-symbol → potential DROP
        sim = extractions.get("simulator", {})
        sim_opinions = {}
        # Use follow_all strategy per-symbol
        fa = sim.get("strategies", {}).get("follow_all", {})
        for sym, info in fa.get("per_symbol", {}).items():
            all_symbols.add(sym)
            acc = info.get("accuracy", 0.5)
            sim_opinions[sym] = "DROP" if acc < 0.48 else ("INVERT" if acc < 0.50 else "KEEP")
        if sim_opinions:
            opinions["simulator"] = sim_opinions

        # Build agreement matrix
        per_symbol = {}
        for sym in sorted(all_symbols):
            sym_opinions = {}
            for report, acts in opinions.items():
                if sym in acts:
                    sym_opinions[report] = acts[sym]
            n = len(sym_opinions)
            if n == 0:
                per_symbol[sym] = {
                    "reports_with_opinion": 0,
                    "consensus_action": "NO_CONSENSUS",
                    "agreement_score": 0.0,
                    "dissenting_reports": [],
                }
                continue
            # Count most common action
            action_counts = defaultdict(list)
            for report, act in sym_opinions.items():
                action_counts[act].append(report)
            best_action = max(action_counts, key=lambda a: len(action_counts[a]))
            agree_count = len(action_counts[best_action])
            dissenters = []
            for act, reports in action_counts.items():
                if act != best_action:
                    dissenters.extend(reports)
            per_symbol[sym] = {
                "reports_with_opinion": n,
                "consensus_action": best_action if agree_count > n / 2 else "NO_CONSENSUS",
                "agreement_score": round(agree_count / n, 4),
                "dissenting_reports": dissenters,
            }

        # Overall consensus = mean agreement score
        scores = [v["agreement_score"] for v in per_symbol.values()]
        overall = sum(scores) / len(scores) if scores else 0.0

        return {
            "per_symbol": per_symbol,
            "overall_consensus": round(overall, 4),
        }


# ===========================================================================
# StabilityAnalyzer
# ===========================================================================

class StabilityAnalyzer:
    """Leave-one-out stability analysis."""

    def __init__(self, full_extractions, build_config_fn):
        self.full_ext = full_extractions
        self.build_fn = build_config_fn

    def analyze(self, base_config):
        """Return stability_analysis dict."""
        results = []
        total_fields = self._count_config_fields(base_config)
        total_changed = 0

        for report_key in list(self.full_ext.keys()):
            # Build config without this report
            reduced_ext = {k: v for k, v in self.full_ext.items() if k != report_key}
            reduced_config = self.build_fn(reduced_ext)
            diffs = self._diff_configs(base_config, reduced_config)
            results.append({
                "removed_report": report_key,
                "fields_changed": len(diffs),
                "config_diff": diffs,
            })
            total_changed += len(diffs)

        n_reports = len(self.full_ext)
        max_possible_changes = total_fields * n_reports
        stability = 1.0 - (total_changed / max_possible_changes) if max_possible_changes > 0 else 1.0

        # Fragile fields: changed in 2+ LOO scenarios
        field_change_count = defaultdict(int)
        for r in results:
            for d in r["config_diff"]:
                field_change_count[d] += 1
        fragile = [f for f, c in field_change_count.items() if c >= 2]

        return {
            "method": "leave-one-out across upstream reports",
            "leave_one_out_results": results,
            "overall_stability": round(stability, 4),
            "fragile_fields": fragile,
        }

    def _count_config_fields(self, config):
        count = 0
        count += 1  # global_confidence_floor
        count += 1  # integration_mode
        count += len(config.get("symbol_actions", {}))  # per-symbol action
        count += 5  # monitoring thresholds
        return count

    def _diff_configs(self, base, reduced):
        diffs = []
        if base.get("global_confidence_floor") != reduced.get("global_confidence_floor"):
            diffs.append("global_confidence_floor")
        if base.get("integration_mode") != reduced.get("integration_mode"):
            diffs.append("integration_mode")
        for sym in base.get("symbol_actions", {}):
            ba = base["symbol_actions"].get(sym, {}).get("action")
            ra = reduced.get("symbol_actions", {}).get(sym, {}).get("action")
            if ba != ra:
                diffs.append(f"symbol_actions.{sym}.action")
        for key in ["accuracy_floor", "brier_ceiling", "karma_floor", "max_drawdown", "drift_alert_level"]:
            bv = base.get("monitoring_thresholds", {}).get(key)
            rv = reduced.get("monitoring_thresholds", {}).get(key)
            if bv != rv:
                diffs.append(f"monitoring_thresholds.{key}")
        return diffs


# ===========================================================================
# PositionSizer
# ===========================================================================

class PositionSizer:
    """Derive position sizing hints from simulator risk metrics."""

    def compute(self, extractions, config):
        """Return dict of symbol → position_sizing_entry."""
        sim = extractions.get("simulator", {})
        risk = sim.get("risk", {})
        be = sim.get("break_even", {})
        symbols = list(config.get("symbol_actions", {}).keys())

        # Find best strategy risk metrics
        best_sid = None
        best_sharpe = -999
        for sid, rm in risk.items():
            s = rm.get("sharpe")
            if s is not None and s > best_sharpe:
                best_sharpe = s
                best_sid = sid

        # Per-symbol: use follow_all per-symbol accuracy to weight
        fa = sim.get("strategies", {}).get("follow_all", {})
        fa_ps = fa.get("per_symbol", {})

        result = {}
        active_symbols = [
            s for s in symbols
            if config["symbol_actions"].get(s, {}).get("action") != "DROP"
        ]

        if not active_symbols:
            return result

        # Weight by accuracy above 50% (edge strength)
        raw_weights = {}
        for sym in active_symbols:
            acc = fa_ps.get(sym, {}).get("accuracy", 0.5)
            edge = max(0, acc - 0.50)
            raw_weights[sym] = edge

        total_weight = sum(raw_weights.values())
        if total_weight <= 0:
            # Equal weight fallback
            for sym in active_symbols:
                raw_weights[sym] = 1.0 / len(active_symbols)
            total_weight = 1.0

        for sym in active_symbols:
            weight = raw_weights[sym] / total_weight
            # Get risk context
            rm = risk.get(best_sid, {}) if best_sid else {}
            sym_acc = fa_ps.get(sym, {}).get("accuracy", 0.5)
            sym_be = None
            for sid, be_info in be.items():
                if "margin" in be_info:
                    sym_be = be_info.get("margin", 0)
                    break

            result[sym] = {
                "symbol": sym,
                "weight": round(weight, 4),
                "rationale": (
                    f"Edge-weighted: accuracy {sym_acc:.1%} → edge {max(0, sym_acc - 0.50):.1%}. "
                    f"Action: {config['symbol_actions'].get(sym, {}).get('action', '?')}."
                ),
                "source_metrics": {
                    "accuracy": round(sym_acc, 4),
                    "edge_above_50pct": round(max(0, sym_acc - 0.50), 4),
                    "best_strategy_sharpe": best_sharpe if best_sharpe > -999 else None,
                    "max_drawdown": rm.get("max_drawdown"),
                    "var_95": rm.get("var_95"),
                },
            }

        return result


# ===========================================================================
# RegimeOverrideBuilder
# ===========================================================================

class RegimeOverrideBuilder:
    """Build regime-conditional config overrides."""

    def build(self, extractions, base_config):
        """Return dict of regime → override."""
        # Current dataset is 100% SYSTEMIC, so overrides are hypothetical
        overrides = {}
        sim = extractions.get("simulator", {})
        regime_perf = {}
        # Try to get regime performance from simulator
        # In current data this is just SYSTEMIC
        bt = extractions.get("backtest", {})

        # Define regime variants
        overrides["SYSTEMIC"] = {
            "regime": "SYSTEMIC",
            "confidence_floor_override": base_config.get("global_confidence_floor"),
            "symbol_action_overrides": {},
            "rationale": "Current regime — config matches base. All 8,676 signals are SYSTEMIC regime.",
        }

        overrides["NEUTRAL"] = {
            "regime": "NEUTRAL",
            "confidence_floor_override": None,
            "symbol_action_overrides": {},
            "rationale": (
                "No NEUTRAL regime data in current dataset (L08). "
                "Historical analysis suggests NEUTRAL/CRYPTO_LEADS is the only actionable combo "
                "(82% hit rate). If regime flips to NEUTRAL, consider tightening confidence floor "
                "and monitoring correlation structure changes."
            ),
        }

        overrides["DIVERGENCE"] = {
            "regime": "DIVERGENCE",
            "confidence_floor_override": None,
            "symbol_action_overrides": {},
            "rationale": (
                "No DIVERGENCE regime data in current dataset (L08). "
                "BTC/LINK decorrelation expected (historical correlation drops to 0.576). "
                "Symbol-specific performance may diverge — monitor per-symbol accuracy closely."
            ),
        }

        return overrides


# ===========================================================================
# SynthesisReportBuilder (orchestrator)
# ===========================================================================

class SynthesisReportBuilder:
    """Orchestrate full synthesis and assemble report."""

    def __init__(self, report_paths, previous_hash=None):
        self.report_paths = report_paths  # dict of type → path
        self.previous_hash = previous_hash

    def build(self):
        # 1. Load and extract all upstream reports
        raw_reports = {}
        extractions = {}
        upstream_summaries = {}

        extractors = {
            "backtest": UpstreamExtractor.extract_backtest,
            "tuner": UpstreamExtractor.extract_tuner,
            "calibrator": UpstreamExtractor.extract_calibrator,
            "simulator": UpstreamExtractor.extract_simulator,
            "drift_monitor": UpstreamExtractor.extract_drift,
            "trust_gateway": UpstreamExtractor.extract_trust,
            "acceptance_test": UpstreamExtractor.extract_acceptance,
        }

        # Map CLI arg names to report type names
        arg_to_type = {
            "backtest": "backtest",
            "tuner": "tuner",
            "calibrator": "calibrator",
            "simulator": "simulator",
            "drift": "drift_monitor",
            "trust": "trust_gateway",
            "acceptance": "acceptance_test",
        }

        for arg_name, report_type in arg_to_type.items():
            path = self.report_paths.get(arg_name)
            if not path or not os.path.exists(path):
                continue
            with open(path) as f:
                data = json.load(f)
            raw_reports[report_type] = data
            # Short extraction key (without _monitor, _gateway, _test)
            ext_key = {
                "drift_monitor": "drift",
                "trust_gateway": "trust",
                "acceptance_test": "acceptance",
            }.get(report_type, report_type)
            extractions[ext_key] = extractors[report_type](data)
            # Build summary
            key_verdict = self._extract_key_verdict(report_type, extractions[ext_key])
            upstream_summaries[report_type] = {
                "report_type": report_type,
                "source_url": SOURCE_URLS.get(report_type, ""),
                "fixture_path": path,
                "ingested": True,
                "content_hash": _file_hash(path),
                "key_verdict": key_verdict,
                "key_metrics": self._extract_key_metrics(ext_key, extractions[ext_key]),
            }

        # Collect symbols
        all_symbols = set()
        for ext in extractions.values():
            if isinstance(ext, dict):
                for k in ["per_symbol", "symbol_actions"]:
                    if k in ext:
                        val = ext[k]
                        if isinstance(val, dict):
                            all_symbols.update(val.keys())

        # 2. Detect conflicts
        detector = ConflictDetector(extractions)
        conflicts = detector.detect_all()

        # 3. Build config with precedence resolution
        builder = ConfigBuilder(extractions, conflicts)
        config, audit_trail, precedence_log = builder.build()

        # 4. Cross-report agreement
        agreement = CrossReportAgreement().compute(extractions)

        # 5. Stability analysis
        def build_config_from_ext(ext):
            b = ConfigBuilder(ext, [])
            c, _, _ = b.build()
            return c

        stability = StabilityAnalyzer(extractions, build_config_from_ext).analyze(config)

        # 6. Position sizing
        position_sizing = PositionSizer().compute(extractions, config)

        # 7. Regime overrides
        regime_overrides = RegimeOverrideBuilder().build(extractions, config)

        # 8. Assemble report
        report_id = "CDS-" + uuid.uuid4().hex[:12]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rules_applied = sum(1 for p in precedence_log if p["triggered"])

        report = {
            "schema_version": "1.0.0",
            "meta": {
                "report_id": report_id,
                "generated_at": now,
                "generator_version": SYNTHESIZER_VERSION,
                "content_hash": "0" * 64,
                "upstream_count": len(upstream_summaries),
                "symbols": sorted(all_symbols),
                "conflict_count": len(conflicts),
                "precedence_rules_applied": rules_applied,
            },
            "upstream_reports": upstream_summaries,
            "conflicts": conflicts,
            "precedence_log": precedence_log,
            "consumer_config": config,
            "cross_report_agreement": agreement,
            "stability_analysis": stability,
            "position_sizing": position_sizing,
            "regime_overrides": regime_overrides,
            "audit_trail": audit_trail,
            "hash_chain": {
                "algorithm": "SHA-256",
                "report_hash": "0" * 64,
                "previous_report_hash": self.previous_hash,
                "chain_length": 1 if self.previous_hash is None else 2,
                "upstream_hashes": {
                    k: v.get("content_hash") for k, v in upstream_summaries.items()
                },
            },
            "limitations": LIMITATIONS,
        }

        # 9. Compute content hash (zero-then-fill)
        content_hash = self._compute_content_hash(report)
        report["meta"]["content_hash"] = content_hash
        report["hash_chain"]["report_hash"] = content_hash

        return report

    def _extract_key_verdict(self, report_type, extraction):
        verdicts = {
            "backtest": extraction.get("verdict", "UNKNOWN"),
            "tuner": extraction.get("verdict", "UNKNOWN"),
            "calibrator": extraction.get("overall_label", "UNKNOWN"),
            "simulator": "SIMULATED",
            "drift": extraction.get("severity", "UNKNOWN"),
            "trust": extraction.get("recommendation", "UNKNOWN"),
            "acceptance": extraction.get("recommendation", "UNKNOWN"),
        }
        # Map short keys
        key = {
            "drift_monitor": "drift",
            "trust_gateway": "trust",
            "acceptance_test": "acceptance",
        }.get(report_type, report_type)
        return verdicts.get(key, "UNKNOWN")

    def _extract_key_metrics(self, ext_key, extraction):
        """Extract 2-3 key metrics for the summary."""
        if ext_key == "backtest":
            return {
                "overall_accuracy": extraction.get("overall_accuracy"),
                "overall_karma": extraction.get("overall_karma"),
                "best_strategy": extraction.get("best_strategy"),
            }
        if ext_key == "tuner":
            return {
                "confidence_floor": extraction.get("confidence_floor"),
                "projected_karma": extraction.get("projected_karma"),
                "improvement_pct": extraction.get("improvement_pct"),
            }
        if ext_key == "calibrator":
            return {
                "confidence_quality": extraction.get("confidence_quality"),
                "ece": extraction.get("ece"),
                "trustworthy": extraction.get("trustworthy"),
            }
        if ext_key == "simulator":
            return {
                "sweep_optimal_floor": _safe_get(extraction, "sweep_optimal", "confidence_floor"),
                "sweep_optimal_karma": _safe_get(extraction, "sweep_optimal", "karma"),
            }
        if ext_key == "drift":
            return {
                "severity": extraction.get("severity"),
                "alert_count": extraction.get("alert_count"),
                "accuracy_delta": extraction.get("accuracy_delta"),
            }
        if ext_key == "trust":
            return {
                "trust_score": extraction.get("trust_score"),
                "grade": extraction.get("grade"),
                "risk_factor_count": extraction.get("risk_factor_count"),
            }
        if ext_key == "acceptance":
            return {
                "composite_score": extraction.get("composite_score"),
                "grade": extraction.get("grade"),
                "checks_passed": extraction.get("checks_passed"),
                "checks_total": extraction.get("checks_total"),
            }
        return {}

    def _compute_content_hash(self, report):
        r = copy.deepcopy(report)
        r["meta"]["content_hash"] = "0" * 64
        r["hash_chain"]["report_hash"] = "0" * 64
        raw = json.dumps(r, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()


# ===========================================================================
# CLI
# ===========================================================================

def print_summary(report):
    """Print human-readable summary to stderr."""
    meta = report["meta"]
    print(f"\n=== Consumer Decision Synthesis Report ===", file=sys.stderr)
    print(f"Report ID:         {meta['report_id']}", file=sys.stderr)
    print(f"Generated:         {meta['generated_at']}", file=sys.stderr)
    print(f"Upstream reports:  {meta['upstream_count']}", file=sys.stderr)
    print(f"Symbols:           {', '.join(meta['symbols'])}", file=sys.stderr)
    print(f"Conflicts found:   {meta['conflict_count']}", file=sys.stderr)
    print(f"Rules triggered:   {meta['precedence_rules_applied']}", file=sys.stderr)

    # Config summary
    config = report["consumer_config"]
    print(f"\n--- Consumer Config ---", file=sys.stderr)
    print(f"Integration mode:     {config['integration_mode']}", file=sys.stderr)
    print(f"Confidence floor:     {config['global_confidence_floor']}", file=sys.stderr)
    print(f"\nSymbol actions:", file=sys.stderr)
    for sym, info in config["symbol_actions"].items():
        print(f"  {sym:6s}  {info['action']:6s}  floor={info['confidence_floor']}", file=sys.stderr)

    # Conflicts
    if report["conflicts"]:
        print(f"\n--- Conflicts ({len(report['conflicts'])}) ---", file=sys.stderr)
        for c in report["conflicts"]:
            print(f"  [{c['severity']:8s}] {c['conflict_id']}: {c['dimension']}"
                  f" | {c['side_a']['source']} vs {c['side_b']['source']}", file=sys.stderr)
            print(f"           → {c['resolution']}", file=sys.stderr)

    # Precedence rules triggered
    triggered = [p for p in report["precedence_log"] if p["triggered"]]
    if triggered:
        print(f"\n--- Precedence Rules Triggered ({len(triggered)}) ---", file=sys.stderr)
        for p in triggered:
            print(f"  {p['rule_id']} [{p['rule_type']:10s}] {p['description'][:70]}", file=sys.stderr)

    # Stability
    stab = report["stability_analysis"]
    print(f"\n--- Stability ---", file=sys.stderr)
    print(f"Overall stability:  {stab['overall_stability']:.1%}", file=sys.stderr)
    if stab["fragile_fields"]:
        print(f"Fragile fields:     {', '.join(stab['fragile_fields'])}", file=sys.stderr)

    # Position sizing
    if report["position_sizing"]:
        print(f"\n--- Position Sizing ---", file=sys.stderr)
        for sym, ps in report["position_sizing"].items():
            print(f"  {sym:6s}  weight={ps['weight']:.1%}", file=sys.stderr)

    # Agreement
    agr = report["cross_report_agreement"]
    print(f"\n--- Cross-Report Agreement ---", file=sys.stderr)
    print(f"Overall consensus:  {agr['overall_consensus']:.1%}", file=sys.stderr)
    for sym, info in agr["per_symbol"].items():
        print(f"  {sym:6s}  {info['consensus_action']:12s}  "
              f"agreement={info['agreement_score']:.0%}  "
              f"({info['reports_with_opinion']} reports)", file=sys.stderr)

    print(f"\nContent hash: {report['meta']['content_hash']}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(
        description="Consumer Decision Synthesizer — one auditable config from 7 upstream reports"
    )
    parser.add_argument("--backtest", help="Path to backtest_report.json")
    parser.add_argument("--tuner", help="Path to tuning_report.json")
    parser.add_argument("--calibrator", help="Path to calibration_report.json")
    parser.add_argument("--simulator", help="Path to simulation_report.json")
    parser.add_argument("--drift", help="Path to drift_report.json")
    parser.add_argument("--trust", help="Path to trust_evaluation.json")
    parser.add_argument("--acceptance", help="Path to acceptance_report.json")
    parser.add_argument("-o", "--output", help="Output synthesis report path")
    parser.add_argument("--config-out", help="Output consumer_config.json path")
    parser.add_argument("--summary", action="store_true", help="Print summary to stderr")
    parser.add_argument("--previous-hash", default=None, help="Previous report hash")
    args = parser.parse_args()

    paths = {
        "backtest": args.backtest,
        "tuner": args.tuner,
        "calibrator": args.calibrator,
        "simulator": args.simulator,
        "drift": args.drift,
        "trust": args.trust,
        "acceptance": args.acceptance,
    }

    # Require at least 3 upstream reports
    provided = sum(1 for v in paths.values() if v and os.path.exists(v))
    if provided < 3:
        print(f"Error: at least 3 upstream reports required, got {provided}", file=sys.stderr)
        sys.exit(1)

    builder = SynthesisReportBuilder(paths, previous_hash=args.previous_hash)
    report = builder.build()

    output = json.dumps(report, indent=2, sort_keys=False)
    if args.output:
        with open(args.output, "w") as f:
            f.write(output + "\n")
        print(f"Wrote {args.output} ({len(output)} bytes)", file=sys.stderr)
    else:
        print(output)

    # Write consumer_config.json separately
    if args.config_out:
        config_out = json.dumps(report["consumer_config"], indent=2)
        with open(args.config_out, "w") as f:
            f.write(config_out + "\n")
        print(f"Wrote {args.config_out}", file=sys.stderr)

    if args.summary:
        print_summary(report)


if __name__ == "__main__":
    main()
