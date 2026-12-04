# BeyonDex Manual Coding Rubric & Helper-Group Operational Protocol

This document specifies the exact manual adjudication rules used to classify all **91 explicitly attributed domestic alerts** (`FIRST_PARTY`), the **150-alert stratified obfuscated/SDK sample** (`seed = 20261211`), and the **13 unambiguous + 2 context-dependent domestic helper groups (`D1`–`D15`)** reported in Tables 3, 4, 5, and 8.

---

## 1. Four-Category Contextual Security Rubric (+ Context-Dependent Qualifier)

Every inspected alert was examined using its ±25-line code window **plus** the full enclosing decompiled class, intra-class callers/imports, and package manifest:

1. **`CONFIRMED_CRYPTO_MISUSE`:** Application-layer or local-storage cryptographic usage that breaks confidentiality, integrity, or unpredictability under our threat model (hardcoded symmetric/HMAC keys, static/all-zero CBC/CTR IVs, deterministic ECB ciphers for secrets/SharedPreferences/config, weak unsalted KDFs, or `java.util.Random` inside 2FA/token generation).
   - **Context-Dependent Qualifier (`YES_PROTOCOL_ADJACENT` / `YES_INPUT_ENTROPY_DEPENDENT`):** Applied transparently when binary-only inspection cannot resolve live server/switch profiles or runtime input entropy:
     - **`D6` (`PinblockTool.java:50`, `Vendor-C`):** `DESede/ECB/PKCS5Padding` inside an acquiring-bank card module. Standard ISO 9564 Format 0/1 PIN blocks use single-block `DESede/ECB/NoPadding`, so `PKCS5Padding` is anomalous, yet static analysis cannot verify the live payment-switch/HSM key profile.
     - **`D7` (`<vendor-b>-dialer/data/i.java:88`, `Vendor-B`):** Unsalted single-pass `SHA-1(str)` truncated to 16 bytes for `SecretKeySpec`. Fails offline guessing resistance if `str` is a low-entropy secret/password, but preserves confidentiality if `str` is already high-entropy.
     - *Sensitivity:* Excluding both context-dependent sites reduces the 40-site primary total to **38 unambiguous confirmed sites** and drops `Vendor-B` from `29` raw alerts to **`0` unambiguous misuses (`1` input-dependent)**.
2. **`PROTOCOL_OR_STANDARD_LEGACY`:** Legacy primitives mandated or historically embedded inside external standards/protocols:
   - EMV ISO/IEC 9797-1 Algorithm 3 Retail MAC (`DES/ECB/NoPadding` inside a manual CBC loop finished with 2-key 3DES) and EMV Book-2 SDAD `SHA-1`.
   - Apache HttpClient `NTLMEngineImpl` (`DES`/`RC4`/`MD5`).
   - RFC 3261 SIP Digest `MD5` (noting RFC 8760 updated SIP Digest to allow `SHA-256`, so static inspection cannot prove whether a deployment's server still mandates `MD5`).
3. **`CHECKSUM_OR_UNKEYED_DIGEST`:** Non-secret `MD5`/`SHA-1` hashes used for file checksums, cache keys, device/advertising IDs, or APK signing certificate fingerprints.
4. **`SCANNER_FALSE_POSITIVE`:** Syntactic match in a non-cryptographic context (e.g., `java.util.Random` selecting a UI banner inside a ViewModel whose class name matched our lexical guard).

---

## 2. Operational Definition of a Helper Group (Merge / Split Rules)

We define a **helper group** (`D1`–`D15`) as a single independently maintained source class or verbatim-duplicated routine sharing the same cryptographic operation, JCA provider binding, and upstream remediation target:

- **Merge Rule:** Call-sites are merged into one helper group when they:
  1. Co-occur within the same helper class for one paired operation (e.g., `Cipher.getInstance` + `IvParameterSpec(new byte[8])` in `CardUtility.des3`, or `getString`/`storeString` encrypt/decrypt pairs inside `D3`), **or**
  2. Represent verified bytecode/source copies of the same helper across R8-renamed classes or multiple independently published apps (e.g., `D1`, `D2`, `D3`, `D4`, `D8`, `D12`).
- **Split Rule:** Call-sites are split into separate helper groups when they reside in **distinct source files, SDK submodules, or class contracts** that require independent code patches (e.g., `D1` `CardUtility.java` static utility vs. `D2` `<VendorA>PrepayCryptoService.java` interface-backed `"BC"` service; `D5` `EncryptorDecryptor.java` vs. `D6` `PinblockTool.java`; `D9` `AuthenticationRepositoryImpl` vs. `D10` `UtilsKt`).
- **Provenance Evidence Qualification:** Table 4 distinguishes **verified cross-app code/metadata identity** (`D1`–`D4`, `D8`, `D12`, `W2`, `S1`–`S2`) from **single-app package-prefix provenance** (`D5`–`D7`, `D9`–`D11`, `D13`–`D15`).

---

## 3. Inter-Researcher Review Summary

The first author adjudicated all 91 domestic alerts and proposed the 15 helper-group boundaries. A second researcher independently reviewed all **15 helper-group boundaries**, all **69 B2B-vendor alerts**, and all **19 protocol-legacy plus borderline verdicts**. Consensus discussion resulted in three concrete refinements:
1. Conservatively keeping `Bank-6`'s `CipherUtility` (`D14`) attributed to `Bank-6` by package namespace rather than merging it into `Vendor-A`'s `D4` (despite importing `Vendor-A`'s `CardUtility`).
2. Separating RFC 3261 SIP Digest calls from storage misuse while explicitly citing RFC 8760's SHA-256 update.
3. Explicitly marking `D6` (acquiring-bank PIN block) and `D7` (unsalted SHA-1 key truncation) as **context-dependent** in Table 4 and reporting sensitivity totals (`38` unambiguous / `2` context-dependent).
