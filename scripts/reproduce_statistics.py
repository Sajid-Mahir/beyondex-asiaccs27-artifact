#!/usr/bin/env python3
"""Reproduce Table 6 (Part A: 12 Holm-adjusted tests; Part B: S1-S10 exploratory
framework-stratified and dual-clustered Fisher exact tests + exact 95% OR CIs)
and Table 8 Part B Wilson 95% CIs using Python 3 stdlib only.
"""
import csv, math, pathlib, collections

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

def load_csv(name):
    with open(DATA / name, encoding="utf-8") as f:
        return list(csv.DictReader(f))

# --- Exact Fisher two-sided p-value & exact conditional 95% OR CI ---
def hypergeom_pmf(k, n1, n2, m1):
    return (math.comb(n1, k) * math.comb(n2, m1 - k)) / math.comb(n1 + n2, m1)

def fisher_2sided(a, b, c, d):
    n1, n2, m1 = a + b, c + d, a + c
    lo, hi = max(0, m1 - n2), min(n1, m1)
    p_obs = hypergeom_pmf(a, n1, n2, m1)
    p = sum(hypergeom_pmf(k, n1, n2, m1) for k in range(lo, hi + 1) if hypergeom_pmf(k, n1, n2, m1) <= p_obs * (1 + 1e-12))
    or_val = (a * d) / (b * c) if (b * c) > 0 else float("inf")
    return or_val, min(1.0, p)

def _nch_cdf(a, n1, n2, m1, omega, upper=True):
    lo, hi = max(0, m1 - n2), min(n1, m1)
    lws = [(k, math.lgamma(n1+1)-math.lgamma(k+1)-math.lgamma(n1-k+1)
               + math.lgamma(n2+1)-math.lgamma(m1-k+1)-math.lgamma(n2-m1+k+1)
               + k * math.log(omega)) for k in range(lo, hi + 1)]
    mx = max(lw for _, lw in lws)
    ws = [(k, math.exp(lw - mx)) for k, lw in lws]
    tot = sum(w for _, w in ws)
    return sum(w for k, w in ws if (k >= a if upper else k <= a)) / tot

def exact_or_ci(a, b, c, d, alpha=0.05):
    n1, n2, m1 = a + b, c + d, a + c
    lo_k, hi_k = max(0, m1 - n2), min(n1, m1)
    if a == lo_k:
        ci_lo = 0.0
    else:
        l, r = 1e-12, 1e6
        for _ in range(100):
            mid = math.exp(0.5 * (math.log(l) + math.log(r)))
            if _nch_cdf(a, n1, n2, m1, mid, upper=True) < alpha / 2:
                l = mid
            else:
                r = mid
        ci_lo = math.exp(0.5 * (math.log(l) + math.log(r)))
    if a == hi_k:
        ci_hi = float("inf")
    else:
        l, r = 1e-12, 1e8
        for _ in range(100):
            mid = math.exp(0.5 * (math.log(l) + math.log(r)))
            if _nch_cdf(a, n1, n2, m1, mid, upper=False) > alpha / 2:
                l = mid
            else:
                r = mid
        ci_hi = math.exp(0.5 * (math.log(l) + math.log(r)))
    return ci_lo, ci_hi

# --- Rank-based non-parametric tests (Spearman, Mann-Whitney U, Kruskal-Wallis) ---
def avg_ranks(xs):
    idx = sorted(range(len(xs)), key=lambda i: xs[i])
    ranks = [0.0] * len(xs)
    i = 0
    while i < len(xs):
        j = i
        while j + 1 < len(xs) and xs[idx[j + 1]] == xs[idx[i]]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[idx[k]] = avg
        i = j + 1
    return ranks

def student_t_two_sided(t, df):
    """Evaluate the two-sided Student t tail for positive integer df."""
    # Substituting t = sqrt(df) * cot(theta) turns the two tails into
    # a single integral of sin(theta) ** (df - 1) over [0, theta_max].
    theta_max = math.atan2(math.sqrt(df), abs(t))
    panels = 16384  # Even panel count for composite Simpson quadrature.
    step = theta_max / panels

    def density(i):
        return math.sin(i * step) ** (df - 1)

    odd = math.fsum(density(i) for i in range(1, panels, 2))
    even = math.fsum(density(i) for i in range(2, panels, 2))
    integral = step * (density(0) + 4 * odd + 2 * even + density(panels)) / 3
    normalizer = 2 * math.exp(math.lgamma((df + 1) / 2) - math.lgamma(df / 2)) / math.sqrt(math.pi)
    return min(1.0, normalizer * integral)

def spearman(x, y):
    rx, ry = avg_ranks(x), avg_ranks(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    if den == 0:
        raise ValueError("Spearman correlation requires two nonconstant variables")
    rho = max(-1.0, min(1.0, num / den))
    if abs(rho) == 1.0:
        return rho, 0.0
    df = len(x) - 2
    t = rho * math.sqrt(df / ((1 - rho) * (1 + rho)))
    return rho, student_t_two_sided(t, df)

def mann_whitney_u(x, y):
    comb = [(v, 0) for v in x] + [(v, 1) for v in y]
    ranks = avg_ranks([v for v, _ in comb])
    n1, n2 = len(x), len(y)
    r1 = sum(r for r, (_, g) in zip(ranks, comb) if g == 0)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    # Tie correction
    cnts = collections.Counter(v for v, _ in comb)
    n = n1 + n2
    tie = sum(c ** 3 - c for c in cnts.values())
    var = (n1 * n2 / 12.0) * ((n + 1) - tie / (n * (n - 1)))
    if var == 0:  # All observations have the same rank.
        return u1, 1.0
    # For a two-sided test move half a unit toward the null mean.
    distance = max(0.0, abs(u1 - n1 * n2 / 2.0) - 0.5)
    p = math.erfc(distance / math.sqrt(2 * var))
    return u1, p

def kruskal_wallis(groups):
    comb = [(v, gi) for gi, grp in enumerate(groups) for v in grp]
    ranks = avg_ranks([v for v, _ in comb])
    n = len(comb)
    sums = [0.0] * len(groups)
    for r, (_, gi) in zip(ranks, comb):
        sums[gi] += r
    h = (12.0 / (n * (n + 1))) * sum((sums[gi] ** 2) / len(groups[gi]) for gi in range(len(groups))) - 3.0 * (n + 1)
    cnts = collections.Counter(v for v, _ in comb)
    tie = 1.0 - sum(c ** 3 - c for c in cnts.values()) / (n ** 3 - n)
    h_corr = h / tie
    # Chi-square df=2 survival = exp(-h/2)
    p = math.exp(-h_corr / 2.0)
    return h_corr, p

def holm(pvals):
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    adj = [0.0] * m
    prev = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, max(prev, pvals[idx] * (m - rank)))
        adj[idx] = val
        prev = val
    return adj

def wilson_ci(k, n, z=1.959963984540054):
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / denom
    return 100 * (center - half), 100 * (center + half)

def cluster_table(rows, cluster_col, val_col):
    clusters = collections.defaultdict(list)
    for r in rows:
        clusters[r[cluster_col]].append(r)
    a = b = c = d = 0
    for cid, members in clusters.items():
        is_crit = any(m["Evaluated_Sector"] == "CRITICAL_INFRA" for m in members)
        pos = any(int(m[val_col]) > 0 for m in members)
        if is_crit:
            if pos: a += 1
            else: b += 1
        else:
            if pos: c += 1
            else: d += 1
    return a, b, c, d

def main():
    rows = load_csv("cohort_131_pseudonymized.csv")
    installs = [int(r["Min_Installs"]) for r in rows]
    scores = [float(r["Origin_Score"]) for r in rows]
    dom = [int(r["Domestic_Candidate_Alerts"]) for r in rows]
    sdk = [int(r["SDK_Alerts"]) for r in rows]
    tot = [int(r["Total_Static_Alerts"]) for r in rows]

    crit = [r for r in rows if r["Evaluated_Sector"] == "CRITICAL_INFRA"]
    oth  = [r for r in rows if r["Evaluated_Sector"] != "CRITICAL_INFRA"]
    nat  = [r for r in rows if r["Framework"] == "Native (Java/Kotlin)"]
    xp   = [r for r in rows if r["Framework"] != "Native (Java/Kotlin)"]

    findings = load_csv("domestic_91_adjudicated_pseudonymized.csv")
    cipher_iv = collections.Counter(r["App_ID"] for r in findings if r["CWE"] in {"CWE-327", "CWE-329"})
    finance = [cipher_iv[r["App_ID"]] for r in rows if r["Genre"] == "FINANCE"]
    nonfinance = [cipher_iv[r["App_ID"]] for r in rows if r["Genre"] != "FINANCE"]

    print("=== TABLE 6 PART A: 12 REPORTED TESTS (HOLM-BONFERRONI) ===")
    print(f"  Spearman: average ranks, two-sided Student t (df={len(rows) - 2}).")
    print("  Mann-Whitney: two-sided asymptotic U, tie and continuity corrections.")
    print(f"  H4c: domestic CWE-327 + CWE-329 candidates per app, including zeros (FINANCE n={len(finance)}, other n={len(nonfinance)}).")
    t_defs = [
        ("H1a", "Installs vs domestic", *spearman(installs, dom)),
        ("H1b", "Installs vs SDK", *spearman(installs, sdk)),
        ("H1c", "Installs vs total", *spearman(installs, tot)),
        ("H2a", "Origin score vs domestic", *spearman(scores, dom)),
        ("H2b", "Origin score vs SDK", *spearman(scores, sdk)),
        ("H3a", "SDK across Tiers 1/2/3", *kruskal_wallis([[int(r["SDK_Alerts"]) for r in rows if r["Tier"] == t] for t in ("Tier 1", "Tier 2", "Tier 3")])),
        ("H3b", "Domestic T1 vs T3", *mann_whitney_u([int(r["Domestic_Candidate_Alerts"]) for r in rows if r["Tier"] == "Tier 1"], [int(r["Domestic_Candidate_Alerts"]) for r in rows if r["Tier"] == "Tier 3"])),
        ("H4a", "Domestic Crit vs Other", *mann_whitney_u([int(r["Domestic_Candidate_Alerts"]) for r in crit], [int(r["Domestic_Candidate_Alerts"]) for r in oth])),
        ("H4b", "Cand inc 17/81 vs 1/50", *fisher_2sided(sum(int(r["Domestic_Candidate_Alerts"])>0 for r in crit), sum(int(r["Domestic_Candidate_Alerts"])==0 for r in crit), sum(int(r["Domestic_Candidate_Alerts"])>0 for r in oth), sum(int(r["Domestic_Candidate_Alerts"])==0 for r in oth))),
        ("H4c", "Cipher/IV count by genre", *mann_whitney_u(finance, nonfinance)),
        ("H5a", "Domestic Native vs XP", *mann_whitney_u([int(r["Domestic_Candidate_Alerts"]) for r in nat], [int(r["Domestic_Candidate_Alerts"]) for r in xp])),
        ("H5b", "DEX inc 18/66 vs 0/65", *fisher_2sided(sum(int(r["Domestic_Candidate_Alerts"])>0 for r in nat), sum(int(r["Domestic_Candidate_Alerts"])==0 for r in nat), 0, len(xp))),
    ]
    padj = holm([x[3] for x in t_defs])
    for (tid, lbl, stat, p), ph in zip(t_defs, padj):
        print(f"  {tid:<4} | {lbl:<26} | stat={stat:.10g} | raw_p={p:.10g} | p_Holm={ph:.10g}")

    print("  H3 descriptive: SDK-attributed alerts per app (sample SD; IQR = statistics.quantiles default)")
    import statistics as _st
    for _t in ("Tier 1", "Tier 2", "Tier 3"):
        _v = [int(r["SDK_Alerts"]) for r in rows if r["Tier"] == _t]
        _q = _st.quantiles(_v, n=4)
        print(f"    {_t}: n={len(_v)} mean={_st.mean(_v):.2f} SD={_st.stdev(_v):.2f} median={_st.median(_v):g} IQR=[{_q[0]:g}, {_q[2]:g}]")

    print("\n=== TABLE 6 PART B: EXPLORATORY SENSITIVITY CHECKS (S1-S10, CONSERVATIVE PRIMARY + INCLUSIVE) ===")
    crit_nat = [r for r in nat if r["Evaluated_Sector"] == "CRITICAL_INFRA"]
    oth_nat  = [r for r in nat if r["Evaluated_Sector"] != "CRITICAL_INFRA"]
    s_defs = [
        ("S1",  "Native share 46/81 vs 20/50",    (len(crit_nat), len(crit)-len(crit_nat), len(oth_nat), len(oth)-len(oth_nat))),
        ("S2",  "All-131 Conservative 11/81 vs 0/50",   (sum(int(r["Conservative_Finding_Records"])>0 for r in crit), sum(int(r["Conservative_Finding_Records"])==0 for r in crit), 0, len(oth))),
        ("S3",  "Native Cand 17/46 vs 1/20",      (sum(int(r["Domestic_Candidate_Alerts"])>0 for r in crit_nat), sum(int(r["Domestic_Candidate_Alerts"])==0 for r in crit_nat), sum(int(r["Domestic_Candidate_Alerts"])>0 for r in oth_nat), sum(int(r["Domestic_Candidate_Alerts"])==0 for r in oth_nat))),
        ("S4",  "Native Conservative 11/46 vs 0/20",    (sum(int(r["Conservative_Finding_Records"])>0 for r in crit_nat), sum(int(r["Conservative_Finding_Records"])==0 for r in crit_nat), 0, len(oth_nat))),
        ("S5",  "Native Incl. 12/46 vs 0/20",     (sum(int(r["Inclusive_Confirmed_Sites"])>0 for r in crit_nat), sum(int(r["Inclusive_Confirmed_Sites"])==0 for r in crit_nat), 0, len(oth_nat))),
        ("S6",  "Prim Clust Cand 12/52 vs 1/28",  cluster_table(rows, "Primary_Cluster_ID", "Domestic_Candidate_Alerts")),
        ("S7",  "Prim Clust Conservative (All 80)",     cluster_table(rows, "Primary_Cluster_ID", "Conservative_Finding_Records")),
        ("S8",  "Prim Clust Conservative (Nat 40)",     cluster_table(nat,  "Primary_Cluster_ID", "Conservative_Finding_Records")),
        ("S9",  "Trans Clust Conservative (All 79)",    cluster_table(rows, "Transitive_Cluster_ID", "Conservative_Finding_Records")),
        ("S10", "Trans Clust Conservative (Nat 39)",    cluster_table(nat,  "Transitive_Cluster_ID", "Conservative_Finding_Records")),
    ]
    raw_ps = []
    for sid, lbl, (a, b, c, d) in s_defs:
        or_v, p_v = fisher_2sided(a, b, c, d)
        lo, hi = exact_or_ci(a, b, c, d)
        raw_ps.append(p_v)
        print(f"  {sid:<4} | {lbl:<30} | {a}/{a+b} vs {c}/{c+d} | OR={or_v:6.2f} [{lo:.2f}, {hi:.2f}] | p={p_v:.4f}")
    h10 = holm(raw_ps)
    print(f"  10-test Holm sensitivity: S4(Nat Conservative)={h10[3]:.4f}, S8(Prim Nat Conservative)={h10[7]:.4f}, S10(Trans Nat Conservative)={h10[9]:.4f}")
    # Also show Inclusive cluster reference (10/29 vs 0/11 and Transitive 9/28 vs 0/11)
    for lbl, sub, col in [("Prim Nat Incl (10/29 vs 0/11)", nat, "Primary_Cluster_ID"), ("Trans Nat Incl (9/28 vs 0/11)", nat, "Transitive_Cluster_ID")]:
        a,b,c,d = cluster_table(sub, col, "Inclusive_Confirmed_Sites")
        or_v, p_v = fisher_2sided(a,b,c,d)
        lo, hi = exact_or_ci(a,b,c,d)
        print(f"  [Incl Ref] {lbl:<30} | {a}/{a+b} vs {c}/{c+d} | OR={or_v:6.2f} [{lo:.2f}, {hi:.2f}] | p={p_v:.4f}")

    print("Unweighted Wilson intervals describe sample proportions; they are not design-adjusted population intervals.")
    print("\n=== TABLE 8 PART B: WILSON 95% CIs (SEEDED SAMPLE n=150) ===")
    s150 = load_csv("sample_150_adjudicated_pseudonymized.csv")
    for strat, col, val in [
        ("OBF_OTHER_60APPS", "Manual_Origin", "REPACKAGED_SDK"),
        ("OBF_OTHER_60APPS", "Manual_Origin", "SHRUNK_FIRST_PARTY"),
        ("OBF_OTHER_60APPS", "Manual_Verdict", "CONFIRMED_MISUSE"),
        ("OBF_BANK3", "Manual_Verdict", "CONFIRMED_MISUSE"),
        ("THIRD_PARTY_SDK", "Manual_Origin", "THIRD_PARTY_SDK"),
        ("THIRD_PARTY_SDK", "Manual_Verdict", "CONFIRMED_MISUSE"),
    ]:
        sub = [r for r in s150 if r["Stratum"] == strat]
        k = sum(1 for r in sub if r[col] == val)
        lo, hi = wilson_ci(k, len(sub))
        print(f"  {strat:<18} | {val:<20} | {k:2d}/{len(sub):2d} ({100*k/len(sub):5.1f}%) | Wilson 95% CI [{lo:.1f}%, {hi:.1f}%]")

if __name__ == "__main__":
    main()
