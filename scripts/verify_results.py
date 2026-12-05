#!/usr/bin/env python3
"""Verify released aggregate counts, primary/sensitivity outcomes, and ledger totals
from the pseudonymized Open Science dataset (stdlib Python 3 only).
Binary-level matching and security judgments are outside this verifier's scope.
"""
import csv, pathlib, collections

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

def load_csv(name):
    with open(DATA / name, encoding="utf-8") as f:
        return list(csv.DictReader(f))

def main():
    cohort = load_csv("cohort_131_pseudonymized.csv")
    dom91 = load_csv("domestic_91_adjudicated_pseudonymized.csv")
    dyn18 = load_csv("dynamic_18_prelogin_pseudonymized.csv")
    samp150 = load_csv("sample_150_adjudicated_pseudonymized.csv")
    cab122 = load_csv("cryptoapi_bench_cases.csv")
    cg36 = load_csv("cryptoguard_36_validation_pseudonymized.csv")
    sdk593 = load_csv("sdk_593_families.csv")

    print("=== 1. TABLE 2: COHORT RESOLUTION, SECTORS & FRAMEWORKS ===")
    assert len(cohort) == 131
    tiers = collections.Counter(r["Tier"] for r in cohort)
    fws = collections.Counter(r["Framework"] for r in cohort)
    secs = collections.Counter(r["Evaluated_Sector"] for r in cohort)
    tot_installs = sum(int(r["Min_Installs"]) for r in cohort)
    assert tiers["Tier 1"] == 43 and tiers["Tier 2"] == 48 and tiers["Tier 3"] == 40
    assert secs["CRITICAL_INFRA"] == 81 and secs["OTHER_CONSUMER"] == 50
    assert fws["Native (Java/Kotlin)"] == 66 and fws["Flutter (Dart)"] == 48 and fws["React Native (JS)"] == 10 and fws["Hybrid WebView"] == 7
    print(f"  [PASS] n=131 APKs | T1/T2/T3={tiers['Tier 1']}/{tiers['Tier 2']}/{tiers['Tier 3']} | Crit/Other=81/50 | Native/XP=66/65 | MinInstalls={tot_installs/1e6:.1f}M")

    print("=== 2. TABLES 3 & 5: ATTRIBUTION & 91 DOMESTIC ADJUDICATIONS ===")
    tot_dom = sum(int(r["Domestic_Candidate_Alerts"]) for r in cohort)
    tot_obf = sum(int(r["Obfuscated_Alerts"]) for r in cohort)
    tot_sdk = sum(int(r["SDK_Alerts"]) for r in cohort)
    assert (tot_dom, tot_obf, tot_sdk, tot_dom + tot_obf + tot_sdk) == (91, 499, 593, 1183)
    assert len(dom91) == 91
    dom_apps = {r["App_ID"] for r in dom91}
    assert len(dom_apps) == 18

    cwe_counts = collections.Counter(r["CWE"] for r in dom91)
    cwe_apps = {c: len({r["App_ID"] for r in dom91 if r["CWE"] == c}) for c in cwe_counts}
    assert cwe_counts["CWE-328"] == 37 and cwe_apps["CWE-328"] == 11
    assert cwe_counts["CWE-327"] == 35 and cwe_apps["CWE-327"] == 7
    assert cwe_counts["CWE-329"] == 11 and cwe_apps["CWE-329"] == 6
    assert cwe_counts["CWE-798"] == 6 and cwe_apps["CWE-798"] == 3
    assert cwe_counts["CWE-330"] == 2 and cwe_apps["CWE-330"] == 2

    verdicts = collections.Counter(r["Contextual_Verdict"] for r in dom91)
    assert verdicts["CONFIRMED_CRYPTO_MISUSE"] == 40
    assert verdicts["CHECKSUM_OR_UNKEYED_DIGEST"] == 31
    assert verdicts["PROTOCOL_OR_STANDARD_LEGACY"] == 19
    assert verdicts["SCANNER_FALSE_POSITIVE"] == 1

    conf = [r for r in dom91 if r["Contextual_Verdict"] == "CONFIRMED_CRYPTO_MISUSE"]
    strict = [r for r in dom91 if r["Verdict_Tier"] == "STRICT_UNAMBIGUOUS_MISUSE"]
    ctx_dep = [r for r in dom91 if r["Verdict_Tier"] == "CONTEXT_DEPENDENT_AMBIGUOUS"]
    assert len(strict) == 38 and len({r["App_ID"] for r in strict}) == 11 and len({r["Helper_Group"] for r in strict}) == 13
    assert len(conf) == 40 and len({r["App_ID"] for r in conf}) == 12 and len({r["Helper_Group"] for r in conf}) == 15
    assert len(ctx_dep) == 2 and {r["Helper_Group"] for r in ctx_dep} == {"D6", "D7"}
    print(f"  [PASS] 1,183 alerts (91 dom / 499 obf / 593 SDK) | Original coding=38 records (13 grp, 11 apps) + 2 ctx-dep = 40 incl.")

    print("=== 3. TABLE 4: VENDOR CONCENTRATION & HELPER GROUPS (CONSERVATIVE PRIMARY AND BROADER SENSITIVITY) ===")
    v_cand = collections.Counter(r["Vendor_ID"] for r in dom91)
    v_str  = collections.Counter(r["Vendor_ID"] for r in strict)
    v_inc  = collections.Counter(r["Vendor_ID"] for r in conf)
    assert (v_cand["Vendor-A"], v_cand["Vendor-B"], v_cand["Vendor-C"]) == (32, 29, 8)
    assert (v_str["Vendor-A"], v_str["Vendor-B"], v_str["Vendor-C"], v_str["In-House"]) == (21, 0, 2, 15)
    assert (v_inc["Vendor-A"], v_inc["Vendor-B"], v_inc["Vendor-C"], v_inc["In-House"]) == (21, 1, 3, 15)
    print(f"  [PASS] Vendor cand=32/29/8 | Original coding=21/0/2 (23/38, 4/11 apps) | Inclusive=21/1/3 (25/40, 5/12 apps)")

    # Sensitivity analysis: set D1 and D2 aside (caller data / payment protocol unresolved).
    assert all(r["Included_In_Main_Analysis"] in {"true", "false"} for r in dom91)
    sens = [r for r in dom91 if r["Included_In_Main_Analysis"] == "true"]
    assert {r["finding_id"] for r in sens} == {r["finding_id"] for r in strict if r["Helper_Group"] not in {"D1", "D2"}}
    assert all(r["Final_Verdict"] == "CONSERVATIVELY_RETAINED_MISUSE" for r in sens)
    assert all(r["Final_Verdict"] == "UNRESOLVED_CALLER_PROTOCOL_CONTEXT" for r in dom91 if r["Helper_Group"] in {"D1", "D2"})
    location = lambda r: (r["App_ID"], r["Redacted_File"], r["Line"])
    assert len({location(r) for r in dom91}) == 89
    assert len({location(r) for r in sens}) == 24
    print("  [PASS] 91 finding records / 89 source locations; primary 26 records / 24 locations")
    v_sens = collections.Counter(r["Vendor_ID"] for r in sens)
    retained_by_app = collections.Counter(r["App_ID"] for r in sens)
    assert all(int(r["Conservative_Finding_Records"]) == retained_by_app[r["App_ID"]] for r in cohort)
    assert len(sens) == 26
    assert len({r["Helper_Group"] for r in sens}) == 11
    assert len({r["App_ID"] for r in sens}) == 11
    assert (v_sens["Vendor-A"], v_sens["Vendor-B"], v_sens["Vendor-C"], v_sens["In-House"]) == (9, 0, 2, 15)
    print("  [PASS] Primary conservative outcome: 26 finding records | 11 groups | 11 apps | Vendor-A/B/C/host-app = 9/0/2/15")

    # Maintainer-confidence thresholds on the 26 retained records.
    level = lambda r: r["Maintainer_Confidence"].split(":")[0].strip()
    by_level = collections.defaultdict(list)
    for r in sens:
        by_level[level(r)].append(r)
    hi, med, pfx = by_level["HIGH"], by_level["MEDIUM"], by_level["PKG_PREFIX_ONLY"]
    assert (len(hi), len(med), len(pfx)) == (6, 7, 13)
    assert (len({r["Helper_Group"] for r in hi}), len({r["Helper_Group"] for r in med}), len({r["Helper_Group"] for r in pfx})) == (1, 3, 7)
    assert all(r["Vendor_ID"] == "In-House" for r in pfx)
    hi_v = collections.Counter(r["Vendor_ID"] for r in hi)
    hm_v = collections.Counter(r["Vendor_ID"] for r in hi + med)
    assert (hi_v["Vendor-A"], hi_v["Vendor-B"], hi_v["Vendor-C"]) == (6, 0, 0)
    assert (hm_v["Vendor-A"], hm_v["Vendor-B"], hm_v["Vendor-C"]) == (9, 0, 2)
    vc = [r for r in hi + med if r["Vendor_ID"] == "Vendor-C"]
    assert len({r["Helper_Group"] for r in vc}) == 1 and len({r["App_ID"] for r in vc}) == 1
    print("  [PASS] Maintainer confidence (26 records): high 6 (1 grp) | medium 7 (3 grp) | prefix-only 13 (7 grp, all host-app)")
    print("         High: Vendor-A 6, B 0, C 0 | High+Medium: Vendor-A 9, B 0, C 2 (one helper, one app)")

    print("=== 4. FIGURE 2: NON-DEX ARCHIVE FORENSICS & JETPACK SNAPSHOT ===")
    flutter = [r for r in cohort if r["Framework"] == "Flutter (Dart)"]
    webview = [r for r in cohort if r["Framework"] == "Hybrid WebView"]
    rn = [r for r in cohort if r["Framework"] == "React Native (JS)"]
    assert sum(int(r["Flutter_Has_NOTICES"]) for r in flutter) == 47
    assert sum(int(r["Flutter_Packaged_Dart_Cipher"]) for r in flutter) == 26
    assert sum(int(r["Flutter_Packaged_Dart_Cipher"]) for r in flutter if r["Evaluated_Sector"] == "CRITICAL_INFRA") == 20
    assert sum(int(r["Flutter_Secure_Storage"]) for r in flutter) == 15
    assert sum(int(r["Has_JS_Crypto"]) for r in webview) == 4
    assert sum(int(r["WebView_Confirmed_JS_Flaw"]) for r in webview) == 3
    assert sum(int(r["Has_JS_Crypto"]) for r in rn) == 2
    jp = [r for r in cohort if r["Jetpack_Security_Version"]]
    assert len(jp) == 28 and sum(int(r["Jetpack_Security_Is_Alpha"]) for r in jp) == 24
    tink = [r for r in cohort if int(r["Tink_In_DEX"])]
    tink_only = [r for r in tink if not r["Jetpack_Security_Version"]]
    assert len(tink) == 30 and len(tink_only) == 3
    print("  [PASS] Flutter Dart 26/48 (20/30 crit) | WebView JS 3/7 (2 inst) | Jetpack 28/131 (24 alpha) | Tink 30 (3 standalone)")

    print("=== 5. TABLE 7: PRE-LOGIN FRIDA REACHABILITY (18 APPS) ===")
    assert len(dyn18) == 18
    assert sum(int(r["Static_Domestic_Sites"]) for r in dyn18) == 91
    assert sum(int(r["Hook_Observable_Sites"]) for r in dyn18) == 89
    assert sum(int(r["Exact_Static_Hits"]) for r in dyn18) == 9
    assert sum(int(r["Total_Runtime_JCA_Calls"]) for r in dyn18) == 3266
    assert sum(int(r["Runtime_1stParty_CWEs"]) for r in dyn18) == 11
    assert sum(int(r["Runtime_Obfuscated_CWEs"]) for r in dyn18) == 12
    assert sum(int(r["Runtime_SDK_CWEs"]) for r in dyn18) == 171
    assert sum(int(r["Runtime_Key_In_RAM"]) for r in dyn18) == 17
    print("  [PASS] 18 apps | 89/91 hook-observable | 9/91 hits | 3,266 calls | 194 auto CWEs (11/12/171) | 17 RAM keys")

    assert collections.Counter(r["Dynamic_Status"] for r in dyn18) == {"EXECUTED_PRE_LOGIN": 11, "EARLY_EXIT": 4, "FRIDA_ATTACH_ERROR": 3}
    attached = [r for r in dyn18 if r["Dynamic_Status"] != "FRIDA_ATTACH_ERROR"]
    assert sum(int(r["Static_Domestic_Sites"]) for r in attached) == 78
    assert sum(int(r["Hook_Observable_Sites"]) for r in attached) == 76
    print("  [PASS] Runtime denominators: 91 overall, 78 attachment-only, 76 attached and hook-eligible")

    print("=== 6. SECTION 6.1 & TABLE 8: CRYPTOAPI-BENCH, CRYPTOGUARD & SAMPLE 150 ===")
    assert len(cab122) == 122
    tp = sum(1 for r in cab122 if r["expected_label"] == "VULNERABLE" and r["semgrep_detected"] == "True")
    fn = sum(1 for r in cab122 if r["expected_label"] == "VULNERABLE" and r["semgrep_detected"] == "False")
    fp = sum(1 for r in cab122 if r["expected_label"] == "SAFE" and r["semgrep_detected"] == "True")
    tn = sum(1 for r in cab122 if r["expected_label"] == "SAFE" and r["semgrep_detected"] == "False")
    assert (tp, fn, fp, tn) == (19, 79, 10, 14)
    assert len(samp150) == 150 and len({r["App_ID"] for r in samp150}) == 67
    assert sum(int(r["Alerts"]) for r in sdk593) == 593
    print(f"  [PASS] CryptoAPI-Bench 122 cases (TP=19, FN=79, FP=10 ABPS, TN=14) | Sample 150 (67 APKs) | Table 10 SDK=593")
    ledger = load_csv("cryptoguard_match_ledger.csv")
    indexed = {r["finding_id"]: r for r in dom91}
    seen = set()
    for entry in ledger:
        ids = entry["Finding_IDs"].split("|")
        assert not (seen & set(ids))
        seen.update(ids)
        count = int(entry["Finding_Multiplicity"])
        assert count == len(ids)
        for fid in ids:
            row = indexed[fid]
            assert (row["App_ID"], row["Helper_Group"], row["CWE"], row["Included_In_Main_Analysis"]) == (entry["App_ID"], entry["Helper_Group"], entry["CWE"], entry["Included_In_Main_Analysis"])
            assert (row["Verdict_Tier"] == "STRICT_UNAMBIGUOUS_MISUSE") == (entry["Original_Strict"] == "true")
        direct = list(filter(None, entry["CG_Direct_Record_IDs"].split("|")))
        inner = list(filter(None, entry["CG_Inner_Class_Record_IDs"].split("|")))
        assert len(set(direct + inner)) == len(direct + inner)
        assert int(entry["Direct_Matched_Findings"]) == min(count, len(direct))
        assert int(entry["Associated_Matched_Findings"]) == min(count, len(direct) + len(inner))
    for subset, expected in [(ledger, (25, 14, 17)), ([r for r in ledger if r["Original_Strict"] == "true"], (24, 13, 16)), ([r for r in ledger if r["Included_In_Main_Analysis"] == "true"], (12, 7, 10))]:
        actual = tuple(sum(int(r[col]) for r in subset) for col in ["Finding_Multiplicity", "Direct_Matched_Findings", "Associated_Matched_Findings"])
        assert actual == expected
        print(f"  [PASS] CG comparison: {actual[0]} finding records, {actual[1]} direct, {actual[2]} including inner-class association")
    cg_metrics = {r["Metric"]: (int(r["Semgrep"]), int(r["CryptoGuard"])) for r in cg36}
    assert cg_metrics["Confirmed_Domestic_Sites_In_CG_Completed"] == (25, 17)
    assert cg_metrics["Original_Strict_Direct_Matches"] == (24, 13)
    assert cg_metrics["Original_Strict_Associated_Matches"] == (24, 16)
    assert cg_metrics["Conservative_Direct_Matches"] == (12, 7)
    assert cg_metrics["Conservative_Associated_Matches"] == (12, 10)
    expected_categories = {"brokencrypto": (4, 30), "brokenhash": (3, 24), "ecbcrypto": (1, 6), "predictablecryptographickey": (0, 7), "predictablepbepassword": (1, 8), "predictableseeds": (7, 14), "staticinitializationvector": (3, 8), "untrustedprng": (0, 1)}
    for category, expected in expected_categories.items():
        vulnerable = [r for r in cab122 if r["category"] == category and r["expected_label"] == "VULNERABLE"]
        assert (sum(r["semgrep_detected"] == "True" for r in vulnerable), len(vulnerable)) == expected
        print(f"  [PASS] Benchmark {category}: {expected[0]}/{expected[1]}")
    print("\nALL TABLE AND AGGREGATE ASSERTIONS PASSED!")

if __name__ == "__main__":
    main()
