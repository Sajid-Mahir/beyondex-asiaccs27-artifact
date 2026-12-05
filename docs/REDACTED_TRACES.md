# Representative Redacted End-to-End Alert-to-Verdict & Merge/Split Traces

All domestic entity names, package prefixes, and live secret bytes are pseudonymized per Appendix A (Ethical Considerations). Reviewers can use these redacted code excerpts to independently assess our manual security verdicts and helper-group merge/split decisions.

---

## 1. Worked SPLIT Example: `D1` (`CardUtility`) vs. `D2` (`<VendorA>PrepayCryptoService`) + 4-App Cross-Role Proof

Although `D1` and `D2` both invoke `DESede/CBC/noPadding` with an all-zero 8-byte IV, JADX decompilation proves they are **two distinct source files in separate SDK submodules with different contracts and provider bindings**, requiring two independent upstream patches:

### Helper Group `D1` — `com/<vendor-a>/sdk/card/CardUtility.java`
- **Role across 4 apps (3 institutions):** `FIRST_PARTY` in `MFS-1` (`:96,:97`), `MFS-1-Agent` (`:98,:99`), `Bank-1` (`:96,:97`); **`THIRD_PARTY_SDK`** in `Bank-6` (`:104,:105`).
- **Redacted Decompiled Body (`MFS-1` & `Bank-6`):**
```java
// File: com/<vendor-a>/sdk/card/CardUtility.java
public static byte[] des3(byte[] data, byte[] keyBytes, boolean encrypt) {
    SecretKeySpec secretKeySpec = new SecretKeySpec(keyBytes, "DESede");
    try {
        Cipher cipher = Cipher.getInstance("DESede/CBC/noPadding"); // Bank-6 adds BouncyCastleProvider.PROVIDER_NAME
        IvParameterSpec ivParameterSpec = new IvParameterSpec(new byte[8]);
        cipher.init(encrypt ? 1 : 2, secretKeySpec, ivParameterSpec);
        return cipher.doFinal(data);
    } catch (Exception e2) { ... }
}
```
*(Immediately below at line 115 sits `encryption_ISO9797_1_MAC`, classified separately as `PROTOCOL_OR_STANDARD_LEGACY`.)*

### Helper Group `D2` — `com/<vendor-a>/sdk/<vendor-a>-prepay/crypto/<VendorA>PrepayCryptoService.java` (R8-renamed `b.java`)
- **Role across 4 apps (3 institutions):** `FIRST_PARTY` in `MFS-1` (`b.java:26,:27`), `MFS-1-Agent` (`b.java:21,:22`), `Bank-1` (`b.java:26,:27`); **`THIRD_PARTY_SDK`** in `Bank-6` (unobfuscated `<VendorA>PrepayCryptoService.java:23,:24`!).
- **Redacted Decompiled Body (`MFS-1` — note JADX preserved original source filename matching `Bank-6`):**
```java
/* JADX INFO: compiled from: <VendorA>PrepayCryptoService.java */
package com.<vendor-a>.sdk.<vendor-a>prepay.crypto;
public class b implements a {
    @Override
    public byte[] DES3(byte[] data, byte[] keyBytes, boolean encrypt) throws <VendorA>PrepayCryptoException {
        SecretKeySpec secretKeySpec = new SecretKeySpec(keyBytes, "DESede");
        Cipher cipher = Cipher.getInstance("DESede/CBC/noPadding", "BC");
        IvParameterSpec ivParameterSpec = new IvParameterSpec(new byte[8]);
        cipher.init(encrypt ? 1 : 2, secretKeySpec, ivParameterSpec);
        return cipher.doFinal(data);
    }
}
```
- **Why Split:** Separate source file, separate submodule (`card/` vs. `prepay/crypto/`), static helper vs. interface-backed service throwing custom exception. Patching `CardUtility` does not patch `<VendorA>PrepayCryptoService`.

---

## 2. Worked MERGE Example: `D3` (6 Sites Across 3 Apps -> 1 Shared Helper Group)

- **Sites Merged:** `MFS-1` (`sdk/p0/i.java:201,245`), `MFS-1-Agent` (`sdk/utils/h.java:202,246`), `Bank-1` (`sdk/r0/g.java:180,224`).
- **Evidence of Identity:** Identical `SharedPreferences` helper class (`getString` decrypt + `storeString` encrypt) with identical 44-line internal offset across all 3 builds; only the package/class leaf was R8-shortened (`p0/i`, `utils/h`, `r0/g`).
```java
public static String getString(String key, byte[] rawKey) {
    String val = appCtx.getSharedPreferences(appCtx.getClass().getCanonicalName(), 4).getString(key, "");
    Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
    cipher.init(2, new SecretKeySpec(rawKey, "AES"));
    return new String(cipher.doFinal(convertHexStringToBytes(val)));
}
public static void storeString(String key, String plain, byte[] rawKey) {
    Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
    cipher.init(1, new SecretKeySpec(rawKey, "AES"));
    editor.putString(key, convertToHex(cipher.doFinal(plain.getBytes())));
}
```
- **Why Merged:** Single upstream SharedPreferences wrapper class in `Vendor-A`'s SDK; replacing ECB with authenticated encryption in this one class eliminates all 6 sites across all 3 apps.

---

## 3. Context-Dependent / Borderline Verdicts (`D6` and `D7`)

### `D6` (`Bank-2` / `Vendor-C` — Protocol-Adjacent PIN Block)
- **Site:** `finding_id=a1e7a00f29060a2def41`, `com/<vendor-c>/<bank-2>/moduleAcq/library/PinblockTool.java:50`
- **Snippet:** `Cipher cipher = Cipher.getInstance("DESede/ECB/PKCS5Padding");`
- **Assessment:** Unlike `D5` (`EncryptorDecryptor.java:41,113`, general `AES/ECB/PKCS7Padding` storage helper), `PinblockTool` sits in an acquiring-bank card module. ISO 9564 Format 0/1 PIN blocks use single-block `DESede/ECB/NoPadding`, so `PKCS5Padding` is anomalous, but binary-only analysis cannot verify the live switch/HSM key profile. Marked `YES_PROTOCOL_ADJACENT`.

### `D7` (`VoIP-1` / `Vendor-B` — Input-Entropy-Dependent SHA-1 Key Truncation)
- **Site:** `finding_id=6ef592c0c36f4b5e4ae2`, `com/<vendor-b>/<vendor-b>-dialer/data/i.java:88`
- **Snippet:** `e = new SecretKeySpec(Arrays.copyOf(MessageDigest.getInstance("SHA-1").digest(str.getBytes(StandardCharsets.UTF_8)), 16), f19176c);`
- **Assessment:** Unsalted, uniterated single-pass `SHA-1` truncated to 128 bits fails offline guessing resistance if `str` is a low-entropy secret/password, whereas high-entropy runtime input preserves confidentiality. Marked `YES_INPUT_ENTROPY_DEPENDENT` (excluding `D7` leaves `Vendor-B` with `0` unambiguous misuses out of `29` raw alerts).

---

## 4. Beyond-DEX WebView JavaScript Traces (`W1` and `W2`)

### `W1` (`Bank-13`, `assets/public/[W1-BUNDLE].js`, 0 Domestic DEX Alerts)
```js
this.password = "[W1-PASSWORD: 16 characters]"; // hardcoded 16-char string literal
this.salt = "[W1-SALT: 64 hex characters]";     // hardcoded 64-char hex salt
this.iv = "[W1-IV: 32 hex characters]";     // static sequential hex IV
this.key = r.PBKDF2(this.password, r.enc.Hex.parse(this.salt), {keySize: 4, iterations: 10});
getEncryptVal(B) {
  let A = r.AES.encrypt(B, this.key, {iv: r.enc.Hex.parse(this.iv)}).ciphertext.toString(r.enc.Base64); ...
}
```

### `W2` (`NBFI-1` `[W2-BUNDLE-A].js` & `NBFI-1-Biz` `[W2-BUNDLE-B].js`, 0 Domestic DEX Alerts)
```js
// 1. Verified Initializer in BOTH SHA-256-matched bundles (identical 36-char UUID-format string literal):
{ ..., encryption: !0, secretKey: "[W2-SECRET: 36 characters]", getAppVersion: "[VERSION-ENDPOINT]", ... }

// 2. Shared Angular/Ionic HTTP interceptor across both apps reading typeof a.a.secretKey === "string":
if (t === a.a.baseUrl + a.a.loginNew) {
  e.emailId  = d.AES.encrypt(e.emailId.toString(),  a.a.secretKey).toString();
  e.mobileNo = d.AES.encrypt(e.mobileNo.toString(), a.a.secretKey).toString();
  e.password = d.AES.encrypt(e.password.toString(), a.a.secretKey).toString();
}
```
- **Origin, Type, & Threat Model:** Direct inspection of the compiled Angular configuration object in both `NBFI-1` and `NBFI-1-Biz` confirms `secretKey` is initialized to the **exact same hardcoded 36-character JavaScript string literal** (`typeof a.a.secretKey === "string"`, not a `WordArray`). Passing a JS string as the second argument to `CryptoJS.AES.encrypt(plaintext, passphrase)` deterministically routes through `PasswordBasedCipher` / OpenSSL `EvpKDF` (single-iteration MD5 key+IV derivation + unauthenticated AES-CBC) using a static client secret embedded in both public APKs. HTTPS/TLS still protects transit against passive on-path eavesdroppers, whereas application-layer encryption fails against any offline APK/archive inspector or TLS-terminating endpoint.

---

## 5. Before-and-After Cluster Memberships for Embedded-SDK Graph Sensitivity (§4.2)

- **Primary Publisher/Vendor Clustering (`80` total clusters, `40` native):**
  - `CLUST_VENDOR_A` (Critical, Native): `{MFS-1, MFS-1-Agent, Bank-1}` (all 3 positive).
  - `CLUST_PUB_002` (Critical, Native, same bank publisher): `{Bank-6 (positive via D14), App-029 (0 domestic alerts)}`.
- **Reassigning `Bank-6` Only (`EmbeddedSDK_Cluster_ID`, `80` total / `40` native):** `CLUST_VENDOR_A` becomes `{MFS-1, MFS-1-Agent, Bank-1, Bank-6}` (1 positive cluster) while `CLUST_PUB_002` retains `{App-029}` (0 positive).
- **Transitive Graph Component Merge (`Transitive_Cluster_ID`, union over publisher OR shared embedded SDK, `79` total / `39` native):** Adding the embedded `Vendor-A` SDK link in `Bank-6` merges `CLUST_VENDOR_A` and `CLUST_PUB_002` into one 5-app connected component `{MFS-1, MFS-1-Agent, Bank-1, Bank-6, App-029}` (`8/51` vs `0/28`, `p = 0.0453` strict all-clusters; `8/28` vs `0/11`, `p = 0.0781` strict native-clusters; `9/28` vs `0/11`, `p = 0.0403` inclusive native-clusters).

---

## 5. Pre-Login Frida Verification (`Bank-3` Same-Key Check & `Telco-3` Reconciliation)

- **`Bank-3` (`D8`):** Automated Frida hook tracks `seenIVs[hexIV]` key-agnostically and fired `CWE-329` on repeated IV `[D8-IV: 16 bytes]` across `<Bank3>_Main.A:70`, `<Bank3>_Main.B:68`, and `A.e.m:64`. Manual cross-check against static `D8` (`<Bank3>_ActivationApp:304`, `<Bank3>_ActivationAppByPin:105`, also found in 19 of 20 sampled R8 records) confirms the exact same hardcoded 16-byte AES key `{ /* D8-KEY: 16 redacted bytes */ }` paired with that identical 16-byte IV.
- **`Telco-3`:** `EncryptionUtils.encryptAES` ran once pre-login with non-zero ASCII IV `0x3132...6566` (`"1234...cdef"`) and `AES/CTR/NoPadding`. Because automated `CWE-329` triggers only on all-zero IVs or IVs repeated >= 2 times, Table 7 records `0*` automated `CWE-329` alerts, while the informational hook stream recorded `RAM_KEY_INVENTORY` (`:30`), `IV_OBSERVED` (`:31`), and `SAFE_CIPHER` (`:33`).

Redaction placeholders preserve reported lengths and equality relationships, but are not executable values. Opaque bundle aliases replace content-derived filenames.
