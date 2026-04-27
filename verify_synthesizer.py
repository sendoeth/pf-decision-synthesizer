#!/usr/bin/env python3
"""Zero-trust verifier for Consumer Decision Synthesis reports.

Independently validates structure, conflict citation, precedence logic,
audit trail completeness, stability analysis, position sizing, hash chain,
and produces a graded verification report.

Usage:
    python3 verify_synthesizer.py synthesis_report.json
    python3 verify_synthesizer.py synthesis_report.json --json -o verification.json
"""

import argparse
import copy
import hashlib
import json
import math
import re
import sys

VERSION = "1.0.0"


def score_to_grade(pct):
    if pct >= 99:
        return "A"
    if pct >= 90:
        return "B"
    if pct >= 75:
        return "C"
    if pct >= 50:
        return "D"
    return "F"


def _safe_get(obj, *keys, default=None):
    current = obj
    for k in keys:
        if isinstance(current, dict) and k in current:
            current = current[k]
        else:
            return default
    return current


class SynthesizerVerifier:
    """Zero-trust verifier with categorized checks."""

    CATEGORIES = [
        "structure", "version", "meta", "upstream_reports",
        "conflict_structure", "conflict_citations",
        "precedence_structure", "precedence_logic",
        "config_structure", "config_logic",
        "agreement_structure", "agreement_logic",
        "stability_structure", "stability_logic",
        "position_sizing", "regime_overrides",
        "audit_trail", "hash_chain", "limitations",
    ]

    REQUIRED_TOP_LEVEL = [
        "schema_version", "meta", "upstream_reports", "conflicts",
        "precedence_log", "consumer_config", "cross_report_agreement",
        "stability_analysis", "position_sizing", "regime_overrides",
        "audit_trail", "hash_chain", "limitations",
    ]

    REPORT_TYPES = [
        "backtest", "tuner", "calibrator", "simulator",
        "drift_monitor", "trust_gateway", "acceptance_test",
    ]

    RULE_TYPES = ["HARD_GATE", "FIRM_GATE", "SOFT_GATE"]
    CONFLICT_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    SYMBOL_ACTIONS = ["KEEP", "INVERT", "DROP"]
    INTEGRATION_MODES = ["FULL", "CONSERVATIVE", "ABORT"]
    VERDICTS = ["VIABLE", "MARGINAL", "UNVIABLE"]
    BIAS_DIRECTIONS = ["OVERSTATED_CONFIDENCE", "UNDERSTATED_RISK", "INDETERMINATE", "OVERSTATED_PERFORMANCE"]
    BIAS_MAGNITUDES = ["LOW", "MODERATE", "HIGH"]

    def __init__(self, report):
        self.report = report
        self.results = []

    def _record(self, category, name, passed, detail=""):
        self.results.append({
            "category": category,
            "name": name,
            "passed": bool(passed),
            "detail": str(detail),
        })

    def verify_all(self):
        self._check_structure()
        self._check_version()
        self._check_meta()
        self._check_upstream_reports()
        self._check_conflict_structure()
        self._check_conflict_citations()
        self._check_precedence_structure()
        self._check_precedence_logic()
        self._check_config_structure()
        self._check_config_logic()
        self._check_agreement_structure()
        self._check_agreement_logic()
        self._check_stability_structure()
        self._check_stability_logic()
        self._check_position_sizing()
        self._check_regime_overrides()
        self._check_audit_trail()
        self._check_hash_chain()
        self._check_limitations()
        return self.results

    # ------------------------------------------------------------------ #
    # 1. structure
    # ------------------------------------------------------------------ #
    def _check_structure(self):
        cat = "structure"
        self._record(cat, "top_level_is_dict", isinstance(self.report, dict))
        for field in self.REQUIRED_TOP_LEVEL:
            present = field in self.report if isinstance(self.report, dict) else False
            self._record(cat, f"has_{field}", present,
                         "present" if present else "MISSING")
        type_map = {
            "schema_version": str, "meta": dict, "upstream_reports": dict,
            "conflicts": list, "precedence_log": list, "consumer_config": dict,
            "cross_report_agreement": dict, "stability_analysis": dict,
            "position_sizing": dict, "regime_overrides": dict,
            "audit_trail": list, "hash_chain": dict, "limitations": list,
        }
        for field, expected in type_map.items():
            val = self.report.get(field) if isinstance(self.report, dict) else None
            self._record(cat, f"{field}_type",
                         isinstance(val, expected) if val is not None else False,
                         f"expected {expected.__name__}")

    # ------------------------------------------------------------------ #
    # 2. version
    # ------------------------------------------------------------------ #
    def _check_version(self):
        cat = "version"
        sv = _safe_get(self.report, "schema_version", default="")
        self._record(cat, "is_semver", bool(re.match(r"^\d+\.\d+\.\d+$", sv)), sv)
        self._record(cat, "is_1.0.0", sv == "1.0.0", sv)

    # ------------------------------------------------------------------ #
    # 3. meta
    # ------------------------------------------------------------------ #
    def _check_meta(self):
        cat = "meta"
        meta = _safe_get(self.report, "meta", default={})
        rid = meta.get("report_id", "")
        self._record(cat, "report_id_cds_prefix", rid.startswith("CDS-"), rid[:20])
        ts = meta.get("generated_at", "")
        self._record(cat, "generated_at_iso",
                     bool(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", ts)), ts[:25])
        ch = meta.get("content_hash", "")
        self._record(cat, "content_hash_hex64",
                     bool(re.match(r"^[0-9a-f]{64}$", ch)), ch[:16] + "...")
        uc = meta.get("upstream_count", 0)
        self._record(cat, "upstream_count_positive",
                     isinstance(uc, int) and uc >= 1, uc)
        syms = meta.get("symbols", [])
        self._record(cat, "symbols_non_empty",
                     isinstance(syms, list) and len(syms) > 0, len(syms))
        cc = meta.get("conflict_count", -1)
        self._record(cat, "conflict_count_non_negative",
                     isinstance(cc, int) and cc >= 0, cc)
        # Conflict count matches actual conflicts
        conflicts = self.report.get("conflicts", []) if isinstance(self.report, dict) else []
        actual = len(conflicts) if isinstance(conflicts, list) else 0
        self._record(cat, "conflict_count_matches_actual",
                     cc == actual, f"meta={cc} vs actual={actual}")
        pra = meta.get("precedence_rules_applied", -1)
        self._record(cat, "precedence_rules_applied_count",
                     isinstance(pra, int) and pra >= 0, pra)

    # ------------------------------------------------------------------ #
    # 4. upstream_reports
    # ------------------------------------------------------------------ #
    def _check_upstream_reports(self):
        cat = "upstream_reports"
        ups = _safe_get(self.report, "upstream_reports", default={})
        self._record(cat, "is_dict", isinstance(ups, dict))
        self._record(cat, "at_least_3", len(ups) >= 3, len(ups))
        for name, entry in ups.items():
            self._record(cat, f"{name}_has_report_type", "report_type" in entry)
            self._record(cat, f"{name}_has_source_url", "source_url" in entry)
            self._record(cat, f"{name}_ingested", entry.get("ingested") is True)
            self._record(cat, f"{name}_has_key_verdict",
                         "key_verdict" in entry and entry["key_verdict"])
            self._record(cat, f"{name}_has_key_metrics",
                         isinstance(entry.get("key_metrics"), dict))
            rt = entry.get("report_type", "")
            self._record(cat, f"{name}_valid_report_type",
                         rt in self.REPORT_TYPES, rt)
            url = entry.get("source_url", "")
            self._record(cat, f"{name}_url_is_https",
                         url.startswith("https://"), url[:40])

    # ------------------------------------------------------------------ #
    # 5. conflict_structure
    # ------------------------------------------------------------------ #
    def _check_conflict_structure(self):
        cat = "conflict_structure"
        conflicts = _safe_get(self.report, "conflicts", default=[])
        self._record(cat, "is_list", isinstance(conflicts, list))
        ids_seen = set()
        for i, c in enumerate(conflicts):
            cid = c.get("conflict_id", "")
            self._record(cat, f"conflict_{i}_has_id",
                         bool(re.match(r"^CONF-", cid)), cid)
            self._record(cat, f"conflict_{i}_id_unique",
                         cid not in ids_seen, cid)
            ids_seen.add(cid)
            self._record(cat, f"conflict_{i}_has_dimension", "dimension" in c)
            sev = c.get("severity", "")
            self._record(cat, f"conflict_{i}_severity_valid",
                         sev in self.CONFLICT_SEVERITIES, sev)
            self._record(cat, f"conflict_{i}_has_resolution", "resolution" in c)
            rr = c.get("resolving_rule", "")
            self._record(cat, f"conflict_{i}_resolving_rule_format",
                         bool(re.match(r"^PR-", rr)), rr)

    # ------------------------------------------------------------------ #
    # 6. conflict_citations
    # ------------------------------------------------------------------ #
    def _check_conflict_citations(self):
        cat = "conflict_citations"
        conflicts = _safe_get(self.report, "conflicts", default=[])
        for i, c in enumerate(conflicts):
            # Side A
            sa = c.get("side_a", {})
            self._record(cat, f"conflict_{i}_side_a_has_source",
                         "source" in sa and sa["source"], sa.get("source"))
            self._record(cat, f"conflict_{i}_side_a_has_claim",
                         "claim" in sa and sa["claim"], str(sa.get("claim", ""))[:40])
            self._record(cat, f"conflict_{i}_side_a_has_evidence",
                         "evidence" in sa and sa["evidence"], str(sa.get("evidence", ""))[:40])
            # Side B
            sb = c.get("side_b", {})
            self._record(cat, f"conflict_{i}_side_b_has_source",
                         "source" in sb and sb["source"], sb.get("source"))
            self._record(cat, f"conflict_{i}_side_b_has_claim",
                         "claim" in sb and sb["claim"], str(sb.get("claim", ""))[:40])
            self._record(cat, f"conflict_{i}_side_b_has_evidence",
                         "evidence" in sb and sb["evidence"], str(sb.get("evidence", ""))[:40])
            # Different sources
            self._record(cat, f"conflict_{i}_different_sources",
                         sa.get("source") != sb.get("source"),
                         f"{sa.get('source')} vs {sb.get('source')}")

    # ------------------------------------------------------------------ #
    # 7. precedence_structure
    # ------------------------------------------------------------------ #
    def _check_precedence_structure(self):
        cat = "precedence_structure"
        log = _safe_get(self.report, "precedence_log", default=[])
        self._record(cat, "is_list", isinstance(log, list))
        self._record(cat, "at_least_one_rule", len(log) >= 1, len(log))
        ids_seen = set()
        for i, p in enumerate(log):
            rid = p.get("rule_id", "")
            self._record(cat, f"rule_{i}_id_format",
                         bool(re.match(r"^PR-", rid)), rid)
            self._record(cat, f"rule_{i}_id_unique",
                         rid not in ids_seen, rid)
            ids_seen.add(rid)
            rt = p.get("rule_type", "")
            self._record(cat, f"rule_{i}_type_valid",
                         rt in self.RULE_TYPES, rt)
            self._record(cat, f"rule_{i}_has_description",
                         "description" in p and len(p.get("description", "")) > 5)
            self._record(cat, f"rule_{i}_has_priority",
                         isinstance(p.get("priority"), int) and p["priority"] >= 1)
            self._record(cat, f"rule_{i}_has_triggered",
                         isinstance(p.get("triggered"), bool))
            self._record(cat, f"rule_{i}_has_affected_fields",
                         isinstance(p.get("affected_fields"), list))

    # ------------------------------------------------------------------ #
    # 8. precedence_logic
    # ------------------------------------------------------------------ #
    def _check_precedence_logic(self):
        cat = "precedence_logic"
        log = _safe_get(self.report, "precedence_log", default=[])
        # Priorities are unique and sequential
        priorities = [p.get("priority", 0) for p in log]
        self._record(cat, "priorities_unique",
                     len(set(priorities)) == len(priorities), priorities)
        self._record(cat, "priorities_sequential",
                     priorities == sorted(priorities), priorities)
        # Hard gates have lowest priorities
        for p in log:
            if p.get("rule_type") == "HARD_GATE":
                soft_priorities = [pp.get("priority", 0) for pp in log
                                   if pp.get("rule_type") == "SOFT_GATE"]
                if soft_priorities:
                    self._record(cat, f"{p['rule_id']}_hard_before_soft",
                                 p.get("priority", 99) < max(soft_priorities),
                                 f"hard={p.get('priority')} vs max_soft={max(soft_priorities)}")
        # Triggered rules have trigger_detail
        for p in log:
            if p.get("triggered"):
                self._record(cat, f"{p['rule_id']}_trigger_detail_present",
                             p.get("trigger_detail") is not None,
                             str(p.get("trigger_detail", ""))[:40])
        # Meta count matches
        triggered_count = sum(1 for p in log if p.get("triggered"))
        meta_count = _safe_get(self.report, "meta", "precedence_rules_applied", default=-1)
        self._record(cat, "triggered_count_matches_meta",
                     triggered_count == meta_count,
                     f"actual={triggered_count} vs meta={meta_count}")
        # At least one HARD_GATE, one FIRM_GATE, one SOFT_GATE defined
        types_seen = set(p.get("rule_type", "") for p in log)
        for rt in self.RULE_TYPES:
            self._record(cat, f"has_{rt.lower()}_rules", rt in types_seen, types_seen)

    # ------------------------------------------------------------------ #
    # 9. config_structure
    # ------------------------------------------------------------------ #
    def _check_config_structure(self):
        cat = "config_structure"
        config = _safe_get(self.report, "consumer_config", default={})
        for fld in ["config_version", "global_confidence_floor", "symbol_actions",
                     "monitoring_thresholds", "integration_mode"]:
            self._record(cat, f"has_{fld}", fld in config,
                         "present" if fld in config else "MISSING")
        # Symbol actions structure
        sa = config.get("symbol_actions", {})
        self._record(cat, "symbol_actions_non_empty", len(sa) >= 1, len(sa))
        for sym, info in sa.items():
            for fld in ["action", "confidence_floor", "rationale"]:
                self._record(cat, f"{sym}_has_{fld}", fld in info,
                             info.get(fld, "MISSING"))
        # Monitoring thresholds
        mt = config.get("monitoring_thresholds", {})
        for fld in ["accuracy_floor", "brier_ceiling", "karma_floor",
                     "max_drawdown", "drift_alert_level"]:
            self._record(cat, f"monitoring_has_{fld}", fld in mt,
                         mt.get(fld, "MISSING"))

    # ------------------------------------------------------------------ #
    # 10. config_logic
    # ------------------------------------------------------------------ #
    def _check_config_logic(self):
        cat = "config_logic"
        config = _safe_get(self.report, "consumer_config", default={})
        # Confidence floor bounded
        gcf = config.get("global_confidence_floor", -1)
        self._record(cat, "confidence_floor_bounded",
                     isinstance(gcf, (int, float)) and 0 <= gcf <= 1, gcf)
        # Integration mode valid
        mode = config.get("integration_mode", "")
        self._record(cat, "integration_mode_valid",
                     mode in self.INTEGRATION_MODES, mode)
        # If ABORT, abort_reason must be present
        if mode == "ABORT":
            self._record(cat, "abort_has_reason",
                         config.get("abort_reason") is not None,
                         config.get("abort_reason"))
        # Symbol actions valid
        sa = config.get("symbol_actions", {})
        for sym, info in sa.items():
            action = info.get("action", "")
            self._record(cat, f"{sym}_action_valid",
                         action in self.SYMBOL_ACTIONS, action)
            cf = info.get("confidence_floor", -1)
            self._record(cat, f"{sym}_floor_bounded",
                         isinstance(cf, (int, float)) and 0 <= cf <= 1, cf)
            self._record(cat, f"{sym}_rationale_non_empty",
                         len(info.get("rationale", "")) > 5,
                         len(info.get("rationale", "")))
        # Monitoring thresholds logic
        mt = config.get("monitoring_thresholds", {})
        af = mt.get("accuracy_floor", -1)
        self._record(cat, "accuracy_floor_bounded",
                     isinstance(af, (int, float)) and 0 <= af <= 1, af)
        bc = mt.get("brier_ceiling", -1)
        self._record(cat, "brier_ceiling_bounded",
                     isinstance(bc, (int, float)) and 0 <= bc <= 1, bc)
        md = mt.get("max_drawdown", 1)
        self._record(cat, "max_drawdown_non_positive",
                     isinstance(md, (int, float)) and md <= 0, md)
        dal = mt.get("drift_alert_level", "")
        self._record(cat, "drift_alert_level_valid",
                     dal in ["LOW", "MEDIUM", "HIGH", "CRITICAL"], dal)

    # ------------------------------------------------------------------ #
    # 11. agreement_structure
    # ------------------------------------------------------------------ #
    def _check_agreement_structure(self):
        cat = "agreement_structure"
        agr = _safe_get(self.report, "cross_report_agreement", default={})
        self._record(cat, "has_per_symbol", "per_symbol" in agr)
        self._record(cat, "has_overall_consensus", "overall_consensus" in agr)
        ps = agr.get("per_symbol", {})
        for sym, info in ps.items():
            for fld in ["reports_with_opinion", "consensus_action",
                         "agreement_score", "dissenting_reports"]:
                self._record(cat, f"{sym}_has_{fld}", fld in info,
                             info.get(fld, "MISSING"))

    # ------------------------------------------------------------------ #
    # 12. agreement_logic
    # ------------------------------------------------------------------ #
    def _check_agreement_logic(self):
        cat = "agreement_logic"
        agr = _safe_get(self.report, "cross_report_agreement", default={})
        oc = agr.get("overall_consensus", -1)
        self._record(cat, "overall_consensus_bounded",
                     isinstance(oc, (int, float)) and 0 <= oc <= 1, oc)
        ps = agr.get("per_symbol", {})
        for sym, info in ps.items():
            score = info.get("agreement_score", -1)
            self._record(cat, f"{sym}_agreement_bounded",
                         isinstance(score, (int, float)) and 0 <= score <= 1, score)
            n = info.get("reports_with_opinion", 0)
            self._record(cat, f"{sym}_reports_non_negative",
                         isinstance(n, int) and n >= 0, n)
            ca = info.get("consensus_action", "")
            self._record(cat, f"{sym}_consensus_action_valid",
                         ca in self.SYMBOL_ACTIONS + ["NO_CONSENSUS"], ca)
            dr = info.get("dissenting_reports", None)
            self._record(cat, f"{sym}_dissenting_is_list",
                         isinstance(dr, list), type(dr).__name__ if dr else "null")

    # ------------------------------------------------------------------ #
    # 13. stability_structure
    # ------------------------------------------------------------------ #
    def _check_stability_structure(self):
        cat = "stability_structure"
        stab = _safe_get(self.report, "stability_analysis", default={})
        for fld in ["method", "leave_one_out_results", "overall_stability", "fragile_fields"]:
            self._record(cat, f"has_{fld}", fld in stab,
                         "present" if fld in stab else "MISSING")
        loo = stab.get("leave_one_out_results", [])
        self._record(cat, "loo_is_list", isinstance(loo, list))
        self._record(cat, "loo_non_empty", len(loo) > 0, len(loo))
        for i, entry in enumerate(loo):
            self._record(cat, f"loo_{i}_has_removed_report",
                         "removed_report" in entry)
            self._record(cat, f"loo_{i}_has_fields_changed",
                         isinstance(entry.get("fields_changed"), int))
            self._record(cat, f"loo_{i}_has_config_diff",
                         isinstance(entry.get("config_diff"), list))

    # ------------------------------------------------------------------ #
    # 14. stability_logic
    # ------------------------------------------------------------------ #
    def _check_stability_logic(self):
        cat = "stability_logic"
        stab = _safe_get(self.report, "stability_analysis", default={})
        os_val = stab.get("overall_stability", -1)
        self._record(cat, "stability_bounded",
                     isinstance(os_val, (int, float)) and 0 <= os_val <= 1, os_val)
        ff = stab.get("fragile_fields", None)
        self._record(cat, "fragile_fields_is_list",
                     isinstance(ff, list), type(ff).__name__ if ff else "null")
        loo = stab.get("leave_one_out_results", [])
        # fields_changed matches len(config_diff)
        for entry in loo:
            fc = entry.get("fields_changed", -1)
            cd = entry.get("config_diff", [])
            self._record(cat, f"loo_{entry.get('removed_report','?')}_fields_match_diff",
                         fc == len(cd), f"fields_changed={fc}, diff_len={len(cd)}")
        # LOO count matches upstream count
        upstream_count = _safe_get(self.report, "meta", "upstream_count", default=0)
        # LOO should have one entry per upstream extraction key
        self._record(cat, "loo_count_reasonable",
                     len(loo) >= 3 and len(loo) <= upstream_count + 2,
                     f"loo={len(loo)}, upstream={upstream_count}")

    # ------------------------------------------------------------------ #
    # 15. position_sizing
    # ------------------------------------------------------------------ #
    def _check_position_sizing(self):
        cat = "position_sizing"
        ps = _safe_get(self.report, "position_sizing", default={})
        self._record(cat, "is_dict", isinstance(ps, dict))
        total_weight = 0
        for sym, entry in ps.items():
            for fld in ["symbol", "weight", "rationale", "source_metrics"]:
                self._record(cat, f"{sym}_has_{fld}", fld in entry,
                             entry.get(fld, "MISSING"))
            w = entry.get("weight", -1)
            self._record(cat, f"{sym}_weight_bounded",
                         isinstance(w, (int, float)) and 0 <= w <= 1, w)
            total_weight += w
            self._record(cat, f"{sym}_rationale_non_empty",
                         len(entry.get("rationale", "")) > 5)
            sm = entry.get("source_metrics", {})
            self._record(cat, f"{sym}_source_metrics_is_dict",
                         isinstance(sm, dict))
        # Weights sum to ~1.0 (if any)
        if ps:
            self._record(cat, "weights_sum_to_one",
                         abs(total_weight - 1.0) < 0.02,
                         f"sum={total_weight:.4f}")
        # Symbols in position sizing match config active symbols
        config_sa = _safe_get(self.report, "consumer_config", "symbol_actions", default={})
        active = [s for s, info in config_sa.items() if info.get("action") != "DROP"]
        for sym in active:
            self._record(cat, f"{sym}_has_sizing", sym in ps,
                         "present" if sym in ps else "MISSING")

    # ------------------------------------------------------------------ #
    # 16. regime_overrides
    # ------------------------------------------------------------------ #
    def _check_regime_overrides(self):
        cat = "regime_overrides"
        ro = _safe_get(self.report, "regime_overrides", default={})
        self._record(cat, "is_dict", isinstance(ro, dict))
        for regime, entry in ro.items():
            for fld in ["regime", "confidence_floor_override",
                         "symbol_action_overrides", "rationale"]:
                self._record(cat, f"{regime}_has_{fld}", fld in entry,
                             entry.get(fld, "MISSING") if fld != "rationale"
                             else str(entry.get(fld, ""))[:30])
            self._record(cat, f"{regime}_rationale_non_empty",
                         len(entry.get("rationale", "")) > 10)
            # Override floor bounded if not null
            cfo = entry.get("confidence_floor_override")
            if cfo is not None:
                self._record(cat, f"{regime}_floor_bounded",
                             0 <= cfo <= 1, cfo)
            # Symbol overrides valid
            sao = entry.get("symbol_action_overrides", {})
            for sym, act in sao.items():
                self._record(cat, f"{regime}_{sym}_action_valid",
                             act in self.SYMBOL_ACTIONS, act)

    # ------------------------------------------------------------------ #
    # 17. audit_trail
    # ------------------------------------------------------------------ #
    def _check_audit_trail(self):
        cat = "audit_trail"
        trail = _safe_get(self.report, "audit_trail", default=[])
        self._record(cat, "is_list", isinstance(trail, list))
        self._record(cat, "non_empty", len(trail) > 0, len(trail))
        # Check each entry
        for i, entry in enumerate(trail):
            for fld in ["field_path", "value", "source_report", "source_field",
                         "resolving_rule", "alternatives_considered"]:
                self._record(cat, f"entry_{i}_has_{fld}", fld in entry,
                             "present" if fld in entry else "MISSING")
            # Alternatives is list
            alts = entry.get("alternatives_considered", None)
            self._record(cat, f"entry_{i}_alternatives_is_list",
                         isinstance(alts, list))
            # Each alternative has required fields
            if isinstance(alts, list):
                for j, alt in enumerate(alts):
                    for afld in ["source", "value", "reason_rejected"]:
                        self._record(cat, f"entry_{i}_alt_{j}_has_{afld}",
                                     afld in alt)
        # Config fields should have audit entries
        config_sa = _safe_get(self.report, "consumer_config", "symbol_actions", default={})
        for sym in config_sa:
            field_path = f"consumer_config.symbol_actions.{sym}.action"
            has_audit = any(e.get("field_path") == field_path for e in trail)
            self._record(cat, f"audit_covers_{sym}_action", has_audit, field_path)
        # Global confidence floor should have audit
        gcf_path = "consumer_config.global_confidence_floor"
        has_gcf = any(e.get("field_path") == gcf_path for e in trail)
        self._record(cat, "audit_covers_global_floor", has_gcf)

    # ------------------------------------------------------------------ #
    # 18. hash_chain
    # ------------------------------------------------------------------ #
    def _check_hash_chain(self):
        cat = "hash_chain"
        hc = _safe_get(self.report, "hash_chain", default={})
        self._record(cat, "algorithm_sha256",
                     hc.get("algorithm") == "SHA-256", hc.get("algorithm"))
        rh = hc.get("report_hash", "")
        self._record(cat, "report_hash_hex64",
                     bool(re.match(r"^[0-9a-f]{64}$", rh)), rh[:16] + "...")
        cl = hc.get("chain_length", 0)
        self._record(cat, "chain_length_positive",
                     isinstance(cl, int) and cl >= 1, cl)
        # Content hash recomputation
        try:
            r = copy.deepcopy(self.report)
            r["meta"]["content_hash"] = "0" * 64
            r["hash_chain"]["report_hash"] = "0" * 64
            raw = json.dumps(r, sort_keys=True, separators=(",", ":"))
            recomputed = hashlib.sha256(raw.encode()).hexdigest()
            reported = self.report.get("meta", {}).get("content_hash", "")
            self._record(cat, "content_hash_matches_recomputation",
                         recomputed == reported,
                         f"recomputed={recomputed[:16]}...")
            self._record(cat, "report_hash_matches_content_hash",
                         hc.get("report_hash") == reported)
        except Exception as e:
            self._record(cat, "content_hash_recomputation", False, str(e))
        # Upstream hashes
        uh = hc.get("upstream_hashes", {})
        self._record(cat, "upstream_hashes_is_dict", isinstance(uh, dict))
        self._record(cat, "upstream_hashes_non_empty", len(uh) > 0, len(uh))
        # Previous hash
        ph = hc.get("previous_report_hash")
        self._record(cat, "previous_hash_valid",
                     ph is None or bool(re.match(r"^[0-9a-f]{64}$", str(ph))),
                     str(ph)[:16] if ph else "null")

    # ------------------------------------------------------------------ #
    # 19. limitations
    # ------------------------------------------------------------------ #
    def _check_limitations(self):
        cat = "limitations"
        lims = _safe_get(self.report, "limitations", default=[])
        self._record(cat, "is_list", isinstance(lims, list))
        self._record(cat, "at_least_6", len(lims) >= 6, len(lims))
        ids_seen = set()
        for i, lim in enumerate(lims):
            for fld in ["id", "description", "bias_direction", "bias_magnitude"]:
                self._record(cat, f"lim_{i}_has_{fld}", fld in lim)
            lid = lim.get("id", "")
            self._record(cat, f"lim_{i}_id_format",
                         bool(re.match(r"^L\d+", lid)), lid)
            self._record(cat, f"lim_{i}_id_unique",
                         lid not in ids_seen, lid)
            ids_seen.add(lid)
            bd = lim.get("bias_direction", "")
            self._record(cat, f"lim_{i}_bias_direction_valid",
                         bd in self.BIAS_DIRECTIONS, bd)
            bm = lim.get("bias_magnitude", "")
            self._record(cat, f"lim_{i}_bias_magnitude_valid",
                         bm in self.BIAS_MAGNITUDES, bm)
            self._record(cat, f"lim_{i}_description_non_empty",
                         len(lim.get("description", "")) > 10)


# ===========================================================================
# CLI
# ===========================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Zero-trust verifier for Consumer Decision Synthesis reports"
    )
    parser.add_argument("report", help="Path to synthesis_report.json")
    parser.add_argument("-o", "--output", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    with open(args.report) as f:
        report = json.load(f)

    verifier = SynthesizerVerifier(report)
    results = verifier.verify_all()

    total = len(results)
    passed = sum(1 for r in results if r["passed"])
    failed = total - passed
    pct = (passed / total * 100) if total > 0 else 0
    grade = score_to_grade(pct)

    by_cat = {}
    for r in results:
        c = r["category"]
        if c not in by_cat:
            by_cat[c] = {"total": 0, "passed": 0, "failed": []}
        by_cat[c]["total"] += 1
        if r["passed"]:
            by_cat[c]["passed"] += 1
        else:
            by_cat[c]["failed"].append(r["name"])

    if args.json:
        output = {
            "verifier_version": VERSION,
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "pass_rate": round(pct, 2),
            "grade": grade,
            "categories": by_cat,
            "results": results,
        }
        text = json.dumps(output, indent=2)
        if args.output:
            with open(args.output, "w") as f:
                f.write(text + "\n")
        else:
            print(text)
    else:
        print(f"\n=== Consumer Decision Synthesizer — Verification Report ===")
        print(f"Verifier version: {VERSION}")
        print(f"Total checks:     {total}")
        print(f"Passed:           {passed}")
        print(f"Failed:           {failed}")
        print(f"Pass rate:        {pct:.1f}%")
        print(f"Grade:            {grade}")
        print(f"\n--- Category Breakdown ---")
        fmt = "{:<30} {:>5}/{:<5} {:>6}"
        for cat in SynthesizerVerifier.CATEGORIES:
            if cat in by_cat:
                info = by_cat[cat]
                cat_pct = info["passed"] / info["total"] * 100 if info["total"] > 0 else 0
                print(fmt.format(cat, info["passed"], info["total"], f"{cat_pct:.0f}%"))
                for name in info["failed"]:
                    print(f"  FAIL: {name}")
        if args.output and not args.json:
            output = {
                "verifier_version": VERSION,
                "total_checks": total,
                "passed": passed,
                "failed": failed,
                "pass_rate": round(pct, 2),
                "grade": grade,
                "categories": by_cat,
                "results": results,
            }
            with open(args.output, "w") as f:
                json.dump(output, f, indent=2)
                f.write("\n")
            print(f"\nWrote {args.output}")
        print()


if __name__ == "__main__":
    main()
