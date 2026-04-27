# Consumer Decision Synthesizer

**Last-mile consumer decision tool** — ingests 7 upstream consumer reports and emits one auditable `consumer_config.json` with conflict detection, precedence resolution, cross-report agreement matrix, leave-one-out stability analysis, position sizing hints, regime-conditional overrides, and per-field audit trails.

Zero external dependencies. Python 3.8+ stdlib only.

## Quick Start

```bash
python3 synthesize_decision.py \
    --backtest fixtures/backtest_report.json \
    --tuner fixtures/tuning_report.json \
    --calibrator fixtures/calibration_report.json \
    --simulator fixtures/simulation_report.json \
    --drift fixtures/drift_report.json \
    --trust fixtures/trust_evaluation.json \
    --acceptance fixtures/acceptance_report.json \
    -o synthesis_report.json \
    --config-out consumer_config.json \
    --summary
```

Minimum 3 upstream reports required. All 7 recommended for full conflict detection.

## What It Does

| Component | Description |
|-----------|-------------|
| **Upstream Extraction** | Standardized extraction from 7 report types (backtest, tuner, calibrator, simulator, drift monitor, trust gateway, acceptance test) |
| **Conflict Detection** | 6 conflict detection methods across symbol actions, confidence floors, verdicts, drift vs trust, calibration vs tuner, break-even |
| **Precedence Resolution** | 11 rules (4 HARD_GATE, 4 FIRM_GATE, 3 SOFT_GATE) applied in priority order |
| **Consumer Config** | Integration mode (FULL/CONSERVATIVE/ABORT), per-symbol actions (KEEP/INVERT/DROP), confidence floors, monitoring thresholds |
| **Cross-Report Agreement** | Per-symbol consensus matrix across 4+ report sources |
| **Stability Analysis** | Leave-one-out: remove each upstream report, measure config field changes |
| **Position Sizing** | Edge-weighted allocation from simulator per-symbol accuracy |
| **Regime Overrides** | SYSTEMIC/NEUTRAL/DIVERGENCE conditional config variants |
| **Audit Trail** | Per-field: value, source report, source field, resolving rule, alternatives considered |
| **Hash Chain** | SHA-256 content hash with zero-then-fill pattern |

## Precedence Rules

| Rule | Type | Description |
|------|------|-------------|
| PR-01 | HARD_GATE | Trust gateway AVOID → ABORT |
| PR-02 | HARD_GATE | Acceptance test NOT_READY → ABORT |
| PR-03 | HARD_GATE | Acceptance hard gate failures → ABORT |
| PR-04 | HARD_GATE | Drift CRITICAL → CONSERVATIVE mode |
| PR-05 | FIRM_GATE | Drift HIGH/DEGRADED → tighten monitoring |
| PR-06 | FIRM_GATE | Calibrator UNDIFFERENTIATED → ignore tuner floor, set to 0.50 |
| PR-07 | FIRM_GATE | Backtest symbol accuracy <50% → DROP (or INVERT if tuner says so) |
| PR-08 | FIRM_GATE | Simulator break-even UNVIABLE → flag baseline risk |
| PR-09 | SOFT_GATE | Tuner INVERT → apply unless backtest contradicts |
| PR-10 | SOFT_GATE | Trust ADOPT_WITH_CAVEATS + acceptance not READY → CONSERVATIVE |
| PR-11 | SOFT_GATE | Sweep optimal differs from tuner floor → note alternative |

## Verification

```bash
python3 verify_synthesizer.py synthesis_report.json
python3 verify_synthesizer.py synthesis_report.json --json -o verification.json
```

19 verification categories, 529 checks. Grading: A >= 99%, B >= 90%, C >= 75%, D >= 50%, F < 50%.

## Tests

```bash
python3 -m pytest tests/test_synthesizer.py -v
```

160 tests across 18 test classes covering extractors, conflict detection, config builder, agreement, stability, position sizing, regime overrides, report builder, verifier, CLI, integration, and edge cases.

## Live Results (April 2026)

From 7 upstream reports on 8,676 resolved signals (March 19 - April 13, 2026):

- **3 conflicts detected**: tuner vs simulator confidence floor (MEDIUM), calibrator UNDIFFERENTIATED vs tuner (HIGH), trust vs acceptance verdict (LOW)
- **4 precedence rules triggered**: PR-06, PR-07, PR-09, PR-11
- **Config**: FULL integration, floor=0.50, BTC=KEEP, ETH=KEEP, LINK=KEEP, SOL=INVERT
- **Stability**: 96.1%, no fragile fields
- **Position sizing**: BTC 52.3%, ETH 36.6%, LINK 11.1%, SOL 0.0%
- **Cross-report agreement**: 87.5% overall, BTC/ETH/LINK 100%, SOL 50% (NO_CONSENSUS)

## Repo Structure

```
pf-decision-synthesizer/
  synthesize_decision.py      # Zero-dep generator (11 classes + CLI)
  synthesizer_schema.json     # JSON Schema draft 2020-12 (15+ $defs)
  verify_synthesizer.py       # Zero-trust verifier (19 categories, 529 checks)
  fixtures/                   # 7 upstream report fixtures (real data)
  examples/
    synthesis_report.json     # Dated report from current artifacts
    consumer_config.json      # Emitted config
  tests/
    test_synthesizer.py       # 160 tests
```

## Upstream Report Sources

| Report | Source |
|--------|--------|
| Backtest | [pf-consumer-backtest](https://github.com/sendoeth/pf-consumer-backtest) |
| Tuner | [pf-consumer-tuner](https://github.com/sendoeth/pf-consumer-tuner) |
| Calibrator | [pf-consumer-calibrator](https://github.com/sendoeth/pf-consumer-calibrator) |
| Simulator | [pf-signal-simulator](https://github.com/sendoeth/pf-signal-simulator) |
| Drift Monitor | [pf-consumer-drift-monitor](https://github.com/sendoeth/pf-consumer-drift-monitor) |
| Trust Gateway | [pf-trust-gateway](https://github.com/sendoeth/pf-trust-gateway) |
| Acceptance Test | [pf-acceptance-test](https://github.com/sendoeth/pf-acceptance-test) |

## Limitations

| ID | Description | Bias Direction | Magnitude |
|----|-------------|----------------|-----------|
| L01 | Treats upstream reports as ground truth — no independent recomputation | INDETERMINATE | MODERATE |
| L02 | Precedence rules are static and hand-coded | INDETERMINATE | MODERATE |
| L03 | Position sizing uses equal-risk heuristic, not proper optimization | OVERSTATED_PERFORMANCE | MODERATE |
| L04 | LOO removes entire reports, not small perturbations | OVERSTATED_CONFIDENCE | LOW |
| L05 | Single-producer assumption — agreement trivially high | OVERSTATED_CONFIDENCE | HIGH |
| L06 | Upstream report staleness not enforced | UNDERSTATED_RISK | MODERATE |
| L07 | In-sample config — all reports use same 25-day dataset | OVERSTATED_PERFORMANCE | HIGH |
| L08 | Regime overrides are placeholders for single-regime dataset | UNDERSTATED_RISK | MODERATE |
