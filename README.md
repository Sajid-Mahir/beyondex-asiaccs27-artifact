# BeyonDex Artifact Package — ACM ASIA CCS 2027 (Anonymous Submission #293)

**Paper Title:** *Beyond Raw Alerts: White-Label Attribution, Contextual Triage, and WebView Cryptographic Misuse in Bangladeshi Android Apps*

This pseudonymized artifact package accompanies our ACM ASIA CCS 2027 submission under the Open Science Policy. All domestic institutions, applications, B2B white-label vendors, regional SDKs, package identifiers, and live secret bytes are pseudonymized prior to coordinated disclosure (Appendix A).

---

## 1. Two Distinct Verification Capabilities

We explicitly distinguish **aggregate regeneration** from **independent manual-verdict reassessment**:

1. **Regenerate Every Aggregate Count, Table, and Statistical Test (`< 1 second`, Python 3 stdlib only):**
   ```bash
   python3 scripts/verify_results.py
   python3 scripts/reproduce_statistics.py
   ```
   - `verify_results.py` asserts every headline count and table total across **Tables 2, 3, 4, 5, 7, 8, and 10**, **Figure 2**, and all **122 labeled CryptoAPI-Bench test cases** from a single reconciled pseudonymized dataset.
   - `reproduce_statistics.py` reproduces all **12 pre-specified Holm–Bonferroni tests (`H1a`–`H5b`)**, all **10 exploratory framework-stratified and dual-clustered Fisher tests (`S1`–`S10`, including strict `11/46` vs. `0/20`, primary clustering, transitive publisher+SDK union clustering, exact conditional 95% OR CIs, and 10-test Holm sensitivity)**, and **Wilson 95% CIs** for the seeded 150-alert obfuscated/SDK audit (`seed = 20261211`).
2. **Independently Reassess Manual Judgments & Pipeline Logic:**
   - `docs/CODING_RUBRIC.md`: Full four-category + context-dependent rubric, 3-part helper-group merge/split rules, and second-researcher consensus notes.
   - `docs/REDACTED_TRACES.md`: Redacted end-to-end code excerpts for the worked split (`D1` vs. `D2` + 4-app cross-role proof), worked merge (`D3`), context-dependent cases (`D6`, `D7`), WebView JS cases (`W1`, `W2`), `Bank-3` same-key IV verification (`D8`), and `Telco-3` runtime reconciliation.
   - `rules/jca_rules.yaml`: Exact Semgrep AST ruleset evaluated on both the 131-APK cohort and CryptoAPI-Bench.
   - `data/cryptoapi_bench_cases.csv`: Complete 122-case official ground-truth mapping (from `CryptoAPI-Bench_details.xlsx` across the 8 categories matching our 5 CWEs) with expected labels and exact Semgrep detection outcomes.
   - `scripts/scan_archive_forensics.py`, `scripts/frida_prelogin_hooks.js`, and `scripts/ecosystem_spider.py`: Sanitized non-DEX archive scanner, Frida v16.2 JCA hooking script, and Play Store BFS discovery/scoring pipeline.

---

## 2. Directory Layout

```text
.
├── README.md
├── data/
│   ├── cohort_131_pseudonymized.csv              # 131 audited apps (Tables 2, 6, Fig. 2)
│   ├── domestic_91_adjudicated_pseudonymized.csv # All 91 domestic alerts (13 unambiguous + 2 ctx-dep groups; Tables 3-5)
│   ├── dynamic_18_prelogin_pseudonymized.csv     # 18 Frida-instrumented apps (Table 7)
│   ├── sample_150_adjudicated_pseudonymized.csv  # Seeded n=150 obfuscated/SDK audit (Table 8B)
│   ├── cryptoguard_36_validation_pseudonymized.csv # CryptoGuard 66-APK cross-validation (Table 8A)
│   ├── cryptoapi_bench_cases.csv                 # Official 122-case CryptoAPI-Bench evaluation (§6.1)
│   └── sdk_593_families.csv                      # 593 SDK alerts by library family (Appendix C Table 10)
├── docs/
│   ├── CODING_RUBRIC.md                          # Adjudication rubric & helper-group merge/split rules
│   └── REDACTED_TRACES.md                        # Redacted end-to-end code traces for D1-D3, D6-D8, W1-W2, Telco-3
├── rules/
│   └── jca_rules.yaml                            # Exact 5-CWE Semgrep AST ruleset
└── scripts/
    ├── verify_results.py                         # Zero-dependency table & count verifier
    ├── reproduce_statistics.py                   # Zero-dependency statistical test suite
    ├── scan_archive_forensics.py                 # Non-DEX Flutter/RN/WebView/Jetpack scanner
    ├── frida_prelogin_hooks.js                   # Frida v16.2 JCA instrumentation hooks
    └── ecosystem_spider.py                       # Sanitized 5-signal BFS discovery script
```

---

## 3. Scope of Restricted Binary Inputs

To respect copyright and prevent exploitation of unpatched Bangladeshi financial and telecom applications during coordinated disclosure via BGD e-GOV CIRT, we withhold proprietary APK binaries, full JADX decompiled source trees, unmasked secret literals, and raw package/SHA-256 identifiers that would de-anonymize institutions on AndroZoo. Re-running binary-level stages (JADX decompilation, Semgrep/CryptoGuard execution, APK archive extraction, and Frida instrumentation) requires authenticated AndroZoo APK access, whereas all downstream attribution, adjudication verification, and statistical analyses reproduce directly from the released pseudonymized tables.
