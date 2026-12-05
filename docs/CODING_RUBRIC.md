# BeyonDex Manual Coding Rubric & Helper-Group Operational Protocol

This document records the manual adjudication rules used for the **91 explicitly attributed domestic alerts** (`FIRST_PARTY`) and the **150-alert stratified obfuscated/SDK sample** (`seed = 20261211`). The original coding comprised **13 strict and 2 context-dependent domestic helper groups** (`D1`–`D15`). Section 2 documents the evidence available for D1 and D2.

---

## 1. Four-Category Contextual Security Rubric (+ Context-Dependent Qualifier)

Every inspected alert was examined using its ±25-line code window **plus** the full enclosing decompiled class, intra-class callers/imports, and package manifest:

1. **`CONFIRMED_CRYPTO_MISUSE`:** Application-layer or local-storage cryptographic usage that breaks confidentiality, integrity, or unpredictability under our threat model (hardcoded symmetric/HMAC keys, static/all-zero CBC/CTR IVs, deterministic ECB ciphers for secrets/SharedPreferences/config, weak unsalted KDFs, or `java.util.Random` inside 2FA/token generation).
   - **Context-Dependent Qualifier (`YES_PROTOCOL_ADJACENT` / `YES_INPUT_ENTROPY_DEPENDENT`):** Applied transparently when binary-only inspection cannot resolve live server/switch profiles or runtime input entropy:
     - **`D6` (`PinblockTool.java:50`, `Vendor-C`):** `DESede/ECB/PKCS5Padding` inside an acquiring-bank card module. Standard ISO 9564 Format 0/1 PIN blocks use single-block `DESede/ECB/NoPadding`, so `PKCS5Padding` is anomalous, yet static analysis cannot verify the live payment-switch/HSM key profile.
     - **`D7` (`<vendor-b>-dialer/data/i.java:88`, `Vendor-B`):** Unsalted single-pass `SHA-1(str)` truncated to 16 bytes for `SecretKeySpec`. Fails offline guessing resistance if `str` is a low-entropy secret/password, but preserves confidentiality if `str` is already high-entropy.
     - The inclusive total is 40 finding records. Excluding D6 and D7 gives 38 finding records under the original strict coding. Vendor-B has 29 candidate alerts, zero originally strict finding records and one input-dependent site.
2. **`PROTOCOL_OR_STANDARD_LEGACY`:** Legacy primitives mandated or historically embedded inside external standards/protocols:
   - EMV ISO/IEC 9797-1 Algorithm 3 Retail MAC (`DES/ECB/NoPadding` inside a manual CBC loop finished with 2-key 3DES) and EMV Book-2 SDAD `SHA-1`.
   - Apache HttpClient `NTLMEngineImpl` (`DES`/`RC4`/`MD5`).
   - RFC 3261 SIP Digest `MD5` (noting RFC 8760 updated SIP Digest to allow `SHA-256`, so static inspection cannot prove whether a deployment's server still mandates `MD5`).
3. **`CHECKSUM_OR_UNKEYED_DIGEST`:** Non-secret `MD5`/`SHA-1` hashes used for file checksums, cache keys, device/advertising IDs, or APK signing certificate fingerprints.
4. **`SCANNER_FALSE_POSITIVE`:** Syntactic match in a non-cryptographic context (e.g., `java.util.Random` selecting a UI banner inside a ViewModel whose class name matched our lexical guard).

---

## 2. Operational Definition of a Helper Group (Merge / Split Rules)

We group finding records by independently maintained source class or by a duplicated routine with the same cryptographic operation, provider binding and upstream remediation target. For D1 we group the shared implementation across builds and record the embedded copy's explicit provider selection.

- **Merge Rule:** Call-finding records are merged into one helper group when they:
  1. Co-occur within the same helper class for one paired operation (e.g., `Cipher.getInstance` + `IvParameterSpec(new byte[8])` in `CardUtility.des3`, or `getString`/`storeString` encrypt/decrypt pairs inside `D3`), **or**
  2. Represent copies of the same helper across R8-renamed classes or independently published apps. For D1, the evidence is a shared implementation with a provider-selection difference. For D2, the source-filename metadata and service interface support the cross-app attribution.
- **Split Rule:** Call-finding records are split into separate helper groups when they reside in **distinct source files, SDK submodules, or class contracts** that require independent code patches (e.g., `D1` `CardUtility.java` static utility vs. `D2` `<VendorA>PrepayCryptoService.java` interface-backed `"BC"` service; `D5` `EncryptorDecryptor.java` vs. `D6` `PinblockTool.java`; `D9` `AuthenticationRepositoryImpl` vs. `D10` `UtilsKt`).
- **Provenance evidence.** Table 4 records cross-app code or metadata evidence for D1–D4, D8, D12, W2 and S1–S2. Attribution of D5–D7, D9–D11 and D13–D15 relies on single-app package-prefix evidence.

**D1 reuse evidence.** Shared implementation across four apps. The embedded copy explicitly selects the provider.

**D1/D2 caller context.** The six CWE-327 records use the following rationale. “The helper selects 3DES-CBC. The available trace does not identify the caller's data or the governing protocol.” The six CWE-329 records document the fixed zero IV. The primary conservative outcome excludes both groups and retains 26 misuse finding records in 11 helper groups across 11 apps. Vendor-A contributes nine finding records, Vendor-C two, Vendor-B zero, and host-app namespaces 15. The original strict and inclusive totals of 38 and 40 are retained as sensitivity results.

---

## 3. Inter-Researcher Review Summary

The first author adjudicated all 91 domestic alerts and proposed the 15 helper-group boundaries. A second researcher reviewed all **15 helper-group boundaries**, all **69 B2B-vendor alerts**, and all **19 protocol-legacy plus borderline verdicts**. Consensus discussion resulted in three concrete refinements:
1. Conservatively keeping `Bank-6`'s `CipherUtility` (`D14`) attributed to `Bank-6` by package namespace rather than merging it into `Vendor-A`'s `D4` (despite importing `Vendor-A`'s `CardUtility`).
2. Separating RFC 3261 SIP Digest calls from storage misuse while explicitly citing RFC 8760's SHA-256 update.
3. Explicitly marking `D6` (acquiring-bank PIN block) and `D7` (unsalted SHA-1 key truncation) as **context-dependent** in Table 4 and reporting sensitivity totals (`38` under the original strict coding / `2` additional context-dependent finding records; the primary conservative outcome excludes D1 and D2 and retains `26` finding records).

## 4. Current outcome and measurement units

The original `Contextual_Verdict`, `Verdict_Tier`, and `Context_Dependent` fields are archival annotations. Current analysis uses `Final_Verdict` and the lowercase Boolean `Included_In_Main_Analysis`. D1/D2 receive `UNRESOLVED_CALLER_PROTOCOL_CONTEXT`, D6/D7 retain `CONTEXT_DEPENDENT_AMBIGUOUS`, and the 26 retained records receive `CONSERVATIVELY_RETAINED_MISUSE`. Other records retain their contextual category.

A finding record represents a CWE-labelled observation. A source location is a unique App_ID/Redacted_File/Line tuple. A helper group represents related operations sharing an implementation or potential repair. The 91 candidate records span 89 locations; the primary 26 span 24 locations in 11 helper groups and 11 apps. Vendor proportions use finding records.

Implementation similarity, likely organizational provenance, and authority to distribute a repair are distinct claims. Package prefixes alone do not establish employee authorship, current maintenance responsibility, or control over every deployed fork.

Retained review materials support second-researcher verification and the consensus refinements above. They do not support an initial agreement percentage or kappa statistic.
