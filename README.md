# BeyonDex Artifact Package — ACM ASIA CCS 2027 (Anonymous Submission #293)

**Paper Title:** *Beyond Raw Alerts: White-Label Attribution, Contextual Triage, and WebView Cryptographic Misuse in Bangladeshi Android Apps*

This pseudonymized artifact package accompanies our ACM ASIA CCS 2027 submission under the Open Science Policy. All domestic institutions, applications, B2B white-label vendors, regional SDKs, package identifiers, and live secret bytes are pseudonymized prior to coordinated disclosure (Appendix A).

The primary domestic outcome is 26 conservatively retained misuse finding records at 24 source locations, grouped into 11 helpers across 11 apps. This excludes D1 and D2 because their caller data and governing payment protocols remain unresolved. Including D1 and D2 gives 38 finding records in 13 groups across 11 apps under the original strict coding. Additionally including the context-dependent D6 and D7 gives 40 finding records in 15 groups across 12 apps. The CSV preserves the original coding and adds `Final_Verdict` and `Included_In_Main_Analysis`. The verifier selects the primary outcome using the latter Boolean and checks it against the final verdicts. All 91 candidate records occupy 89 source locations, defined by App_ID, Redacted_File, and Line. Two D8 locations each have key and IV finding records. Legacy columns containing `Sites` retain their historical names and count finding records. The cohort adds `Conservative_Finding_Records`.

---

## 1. Two Distinct Verification Capabilities

We explicitly distinguish **aggregate regeneration** from **independent manual-verdict reassessment**:

1. **Recompute counts and statistical tests with the Python 3 standard library.**
   ```bash
   python3 scripts/verify_results.py
   python3 scripts/reproduce_statistics.py
   python3 scripts/reproduce_sample.py
   ```
   - `verify_results.py` checks cohort and alert totals, domestic verdicts and helper-group counts (including the 26-record / 24-location / 11-group / 11-app primary conservative result excluding D1/D2 and maintainer-confidence thresholds), vendor counts, archive and runtime summaries, and the detection totals for **122 labeled CryptoAPI-Bench cases**.
   - `reproduce_statistics.py` reproduces all **12 reported Holm–Bonferroni tests (`H1a`–`H5b`)**, all **10 exploratory framework-stratified and dual-clustered Fisher tests (`S1`–`S10`, including strict `11/46` vs. `0/20`, primary clustering, transitive publisher+SDK union clustering, exact conditional 95% OR CIs, and 10-test Holm sensitivity)**, and **Wilson 95% CIs** for the seeded 150-alert obfuscated/SDK audit (`seed = 20261211`).
   - Table 6A uses average ranks and a two-sided Student t approximation (129 degrees of freedom) for the five Spearman tests. Mann–Whitney tests use the tie-corrected asymptotic distribution with continuity correction. H4c counts domestic CWE-327 and CWE-329 candidates per app, including zeros, for the 71 FINANCE apps and 60 other apps. Holm adjustment uses all 12 unrounded p-values.
   - **Table 8A (CryptoGuard).** The released records support recomputation of domestic finding counts, helper-group counts, and cohort statistics. The pseudonymous `data/cryptoguard_match_ledger.csv` reconstructs direct and inner-class agreement for the 25 compared inclusive findings, including original-coding and conservative subsets. See `docs/REPRODUCTION_DETAILS.md` for units, multiplicity, match criteria, and remaining binary-level limitations. Protocol/checksum and CG-only rows in the aggregate CSV remain author summaries outside this ledger.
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
│   ├── domestic_91_adjudicated_pseudonymized.csv # 91 domestic alerts (13 originally strict + 2 context-dependent groups)
│   ├── dynamic_18_prelogin_pseudonymized.csv     # 18 Frida-instrumented apps (Table 7)
│   ├── sample_150_adjudicated_pseudonymized.csv  # Seeded n=150 obfuscated/SDK audit (Table 8B)
│   ├── cryptoguard_36_validation_pseudonymized.csv # Aggregate CryptoGuard summary (36/66 APKs completed, Table 8A)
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

To respect copyright and prevent exploitation of unpatched Bangladeshi financial and telecom applications during coordinated disclosure via BGD e-GOV CIRT, we withhold proprietary APK binaries, full JADX decompiled source trees, unmasked secret literals, and raw package/SHA-256 identifiers that would de-anonymize institutions on AndroZoo. Re-running binary-level stages (JADX decompilation, Semgrep/CryptoGuard execution, APK archive extraction, and Frida instrumentation) requires authenticated AndroZoo APK access. Section 1 describes which results reviewers can recompute from the released records.

## 4. Added reproduction evidence

- `data/cryptoguard_match_ledger.csv` links class/CWE/algorithm comparisons to domestic finding IDs. Direct and associated counts are 13/24 and 16/24 under the original strict coding, 14/25 and 17/25 inclusive, and 7/12 and 10/12 on the conservative subset in completed runs.
- `data/sample_1092_frame.csv` and `scripts/reproduce_sample.py` reproduce all 150 sampled record identities and report CWE-stratum inclusion probabilities.
- `Final_Verdict` and `Included_In_Main_Analysis` identify current adjudication separately from original labels.
- Runtime `EARLY_EXIT` records a session outcome without an inferred cause. Observation denominators are 91 overall records, 78 records in attachable apps, and 76 records both attachable and hook-eligible.
- `verify_results.py` also checks source-location totals and per-category benchmark detections.

The hypothesis timing is not established by the released materials. Reported tests are not described as preregistered. Wilson intervals summarize unweighted sample proportions and are not adjusted for unequal CWE inclusion probabilities or app clustering.
