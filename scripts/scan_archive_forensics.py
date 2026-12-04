#!/usr/bin/env python3
"""
scan_archive_forensics.py
Full-corpus (n=131) APK archive forensics for ACM ASIA CCS 2027:
  1. Verifies APK SHA-256 against resolved_200_androzoo.csv.
  2. Extracts META-INF/androidx.security_security-crypto*.version across all 131 APKs
     plus Google Tink, SQLCipher, Conscrypt, BouncyCastle, and flutter_secure_storage markers.
  3. Inspects all 48 Flutter APKs (NOTICES.Z / NOTICES / libapp.so strings) for Dart crypto libraries.
  4. Inspects all 10 React Native + 7 Hybrid WebView APKs (index.android.bundle / assets/www) for JS crypto.

Zero external dependencies beyond Python 3 stdlib (+ requests only if --download-missing is used).
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import os
import re
import sys
import time
import zipfile
import zlib
from collections import Counter
from pathlib import Path

DART_CRYPTO_PACKAGES = {
    "pointycastle",
    "encrypt",
    "crypto",
    "cryptography",
    "cryptography_flutter",
    "flutter_secure_storage",
    "flutter_secure_storage_android",
    "jwt_decoder",
    "dart_jsonwebtoken",
    "steel_crypt",
    "aes_crypt",
    "aes_crypt_null_safe",
    "cipher2",
    "fast_rsa",
    "rsa_encrypt",
    "xxhash",
    "sqflite_sqlcipher",
    "biometric_storage",
    "pinenacl",
    "sodium",
    "sodium_libs",
    "flutter_sodium",
    "basic_utils",
    "asn1lib",
    "jose",
    "bcrypt",
    "argon2",
    "flutter_string_encryption",
    "flutter_aes_ecb_pkcs5",
    "ninja",
    "hive",
    "hive_flutter",
}

DART_PURE_CRYPTO_ONLY = {
    "pointycastle",
    "encrypt",
    "crypto",
    "cryptography",
    "cryptography_flutter",
    "jwt_decoder",
    "dart_jsonwebtoken",
    "steel_crypt",
    "aes_crypt",
    "aes_crypt_null_safe",
    "cipher2",
    "fast_rsa",
    "rsa_encrypt",
    "xxhash",
    "pinenacl",
    "sodium",
    "sodium_libs",
    "flutter_sodium",
    "basic_utils",
    "asn1lib",
    "jose",
    "bcrypt",
    "argon2",
    "flutter_string_encryption",
    "flutter_aes_ecb_pkcs5",
    "ninja",
}

JS_CRYPTO_PATTERNS = {
    "crypto-js": re.compile(rb"crypto-js|CryptoJS", re.IGNORECASE),
    "cryptojs_aes": re.compile(rb"CryptoJS\.AES|AES\.encrypt|AES\.decrypt"),
    "cryptojs_ecb": re.compile(rb"CryptoJS\.mode\.ECB|mode\.ECB"),
    "cryptojs_weak_cipher": re.compile(rb"CryptoJS\.(DES|TripleDES|RC4|Rabbit)"),
    "cryptojs_weak_hash": re.compile(rb"CryptoJS\.(MD5|SHA1)"),
    "react_native_crypto": re.compile(rb"react-native-crypto|react-native-aes|react-native-quick-crypto", re.IGNORECASE),
    "react_native_secure_storage": re.compile(rb"react-native-keychain|react-native-encrypted-storage|expo-secure-store|rn-secure-storage", re.IGNORECASE),
    "expo_crypto": re.compile(rb"expo-crypto", re.IGNORECASE),
    "jsencrypt_forge_sjcl": re.compile(rb"JSEncrypt|node-forge|sjcl\.encrypt|tweetnacl|bcryptjs", re.IGNORECASE),
}

LIBAPP_CRYPTO_MARKERS = [
    b"pointycastle",
    b"AESFastEngine",
    b"ECBBlockCipher",
    b"CBCBlockCipher",
    b"GCMBlockCipher",
    b"PaddedBlockCipher",
    b"flutter_secure_storage",
    b"package:encrypt/",
    b"package:crypto/",
    b"package:cryptography/",
]


def load_env_key(repo_root: Path) -> str:
    env_file = repo_root / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                if k.strip() == "ANDROZOO_API_KEY":
                    return v.strip().strip("'\"")
    return os.getenv("ANDROZOO_API_KEY", "").strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def parse_flutter_notices(raw_text: str) -> list[str]:
    """Extract package names from Flutter's NOTICES / NOTICES.Z file."""
    found = set()
    # Flutter NOTICES sections start with package name lines right after divider lines (-----...)
    # or at the very start of the file. Also match 'package:<name>/' if present.
    blocks = re.split(r"\n-{20,}\n", raw_text)
    for block in blocks:
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        header = lines[0]
        # Sometimes multiple package names appear on top lines before license text
        for candidate in lines[:3]:
            low = candidate.lower().strip()
            if low in DART_CRYPTO_PACKAGES:
                found.add(low)
    # Also scan for exact package:<pkg>/ references
    for m in re.finditer(r"package:([a-z0-9_]+)/", raw_text):
        pkg = m.group(1)
        if pkg in DART_CRYPTO_PACKAGES:
            found.add(pkg)
    return sorted(found)


def scan_dex_bytes_for_markers(zf: zipfile.ZipFile, names: list[str]) -> dict[str, bool]:
    """Check classes*.dex for key library descriptors without running JADX."""
    markers = {
        "has_tink": b"Lcom/google/crypto/tink/",
        "has_tink_keyset_mgr": b"AndroidKeysetManager",
        "has_tink_keystore_aead": b"AndroidKeystoreKmsClient",
        "has_jetpack_security_dex": b"Landroidx/security/crypto/EncryptedSharedPreferences;",
        "has_flutter_secure_storage_dex": b"Lcom/it_nomads/fluttersecurestorage/",
        "has_sqlcipher_dex": b"Lnet/sqlcipher/",
        "has_conscrypt_dex": b"Lorg/conscrypt/",
        "has_bouncycastle_dex": b"Lorg/bouncycastle/",
    }
    results = {k: False for k in markers}
    dex_names = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
    for dn in dex_names:
        try:
            data = zf.read(dn)
        except Exception:
            continue
        for k, pat in markers.items():
            if not results[k] and pat in data:
                results[k] = True
    return results


def download_from_androzoo(sha256: str, dest: Path, api_key: str) -> bool:
    import urllib.request
    import urllib.parse

    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(".apk.part")
    url = "https://androzoo.uni.lu/api/download?" + urllib.parse.urlencode(
        {"apikey": api_key, "sha256": sha256.upper()}
    )
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ThesisArchiveAudit/1.0"})
        with urllib.request.urlopen(req, timeout=180) as resp, part.open("wb") as out:
            while True:
                chunk = resp.read(1 << 18)
                if not chunk:
                    break
                out.write(chunk)
        part.replace(dest)
        return True
    except Exception as exc:
        print(f"  [!] Download failed for {dest.name}: {exc}", file=sys.stderr)
        if part.exists():
            part.unlink()
        return False


def inspect_apk(apk_path: Path, expected_sha256: str, framework: str) -> dict:
    actual_sha = sha256_file(apk_path)
    rec = {
        "apk_present": True,
        "apk_sha256": actual_sha,
        "sha256_match": (actual_sha == expected_sha256.lower()) if expected_sha256 else None,
        "apk_size_bytes": apk_path.stat().st_size,
        "androidx_security_crypto_version": None,
        "androidx_security_crypto_ktx_version": None,
        "androidx_security_is_alpha": False,
        "flutter_has_notices": False,
        "flutter_crypto_packages": [],
        "flutter_pure_crypto_packages": [],
        "flutter_has_secure_storage_pkg": False,
        "flutter_libapp_present": False,
        "flutter_libapp_crypto_markers": [],
        "js_crypto_files": [],
        "js_crypto_patterns": [],
        "has_rn_bundle": False,
        "has_webview_assets": False,
        "dex_markers": {},
        "error": None,
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()
            name_set = set(names)

            # 1. Jetpack Security version manifests
            for ver_path, field in [
                ("META-INF/androidx.security_security-crypto.version", "androidx_security_crypto_version"),
                ("META-INF/androidx.security_security-crypto-ktx.version", "androidx_security_crypto_ktx_version"),
            ]:
                if ver_path in name_set:
                    ver = zf.read(ver_path).decode("utf-8", errors="ignore").strip()
                    rec[field] = ver
                    if "alpha" in ver.lower() or "beta" in ver.lower() or "rc" in ver.lower():
                        rec["androidx_security_is_alpha"] = True

            # 2. DEX library markers across all 131 APKs
            rec["dex_markers"] = scan_dex_bytes_for_markers(zf, names)

            # 3. Flutter inspection (NOTICES.Z / NOTICES / libapp.so)
            notices_text = None
            if "assets/flutter_assets/NOTICES.Z" in name_set:
                rec["flutter_has_notices"] = True
                raw = zf.read("assets/flutter_assets/NOTICES.Z")
                try:
                    notices_text = zlib.decompress(raw, 16 + zlib.MAX_WBITS).decode("utf-8", errors="ignore")
                except Exception:
                    try:
                        notices_text = zlib.decompress(raw).decode("utf-8", errors="ignore")
                    except Exception:
                        notices_text = ""
            elif "assets/flutter_assets/NOTICES" in name_set:
                rec["flutter_has_notices"] = True
                notices_text = zf.read("assets/flutter_assets/NOTICES").decode("utf-8", errors="ignore")

            if notices_text:
                pkgs = parse_flutter_notices(notices_text)
                rec["flutter_crypto_packages"] = pkgs
                rec["flutter_pure_crypto_packages"] = [p for p in pkgs if p in DART_PURE_CRYPTO_ONLY]
                rec["flutter_has_secure_storage_pkg"] = any(
                    p.startswith("flutter_secure_storage") for p in pkgs
                )

            libapp_entries = [n for n in names if n.endswith("/libapp.so") or n == "libapp.so"]
            if libapp_entries:
                rec["flutter_libapp_present"] = True
                # Inspect one ABI copy to keep fast
                try:
                    libdata = zf.read(libapp_entries[0])
                    rec["flutter_libapp_crypto_markers"] = [
                        m.decode("ascii") for m in LIBAPP_CRYPTO_MARKERS if m in libdata
                    ]
                except Exception:
                    pass

            # 4. React Native & Hybrid WebView JS assets
            js_files = []
            js_hits = set()
            for n in names:
                low = n.lower()
                if low == "assets/index.android.bundle" or low.endswith(".bundle"):
                    rec["has_rn_bundle"] = True
                    try:
                        bdata = zf.read(n)
                        for pat_name, rx in JS_CRYPTO_PATTERNS.items():
                            if rx.search(bdata):
                                js_hits.add(pat_name)
                    except Exception:
                        pass
                elif (low.startswith("assets/www/") or low.startswith("assets/public/") or low.startswith("assets/")) and low.endswith(".js"):
                    if low.startswith("assets/www/") or low.startswith("assets/public/"):
                        rec["has_webview_assets"] = True
                    if any(tok in low for tok in ("crypto", "aes", "des", "rc4", "md5", "sha1", "sha256", "encrypt", "cipher", "sjcl", "forge")):
                        js_files.append(n)
                    # Also scan JS file contents (cap at 5 MB per file)
                    try:
                        info = zf.getinfo(n)
                        if info.file_size <= 5 * 1024 * 1024:
                            jdata = zf.read(n)
                            for pat_name, rx in JS_CRYPTO_PATTERNS.items():
                                if rx.search(jdata):
                                    js_hits.add(pat_name)
                    except Exception:
                        pass
            rec["js_crypto_files"] = sorted(js_files)
            rec["js_crypto_patterns"] = sorted(js_hits)
    except Exception as exc:
        rec["error"] = str(exc)

    return rec


def main():
    ap = argparse.ArgumentParser(description="Full 131-APK archive forensics scanner for ASIA CCS 2027")
    ap.add_argument("--repo-root", type=Path, default=Path("."), help="Path to workspace root")
    ap.add_argument("--apk-cache", type=Path, default=Path("apk_cache"), help="Directory containing <pkg>.apk files")
    ap.add_argument("--out-dir", type=Path, default=Path("asiaccs27_return/archive_forensics"), help="Output directory")
    ap.add_argument("--download-missing", action="store_true", help="Download missing APKs from AndroZoo using .env")
    ap.add_argument("--only-cached", action="store_true", help="Scan only APKs currently present in --apk-cache")
    args = ap.parse_args()

    repo = args.repo_root.resolve()
    apk_dir = args.apk_cache if args.apk_cache.is_absolute() else (repo / args.apk_cache)
    out_dir = args.out_dir if args.out_dir.is_absolute() else (repo / args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    summary_rows = list(csv.DictReader((repo / "phase1_app_summary_matrix.csv").open(encoding="utf-8")))
    completed = [r for r in summary_rows if r.get("Audit_Status") == "COMPLETED"]
    hash_map = {
        r["Package"]: r["sha256"].strip().lower()
        for r in csv.DictReader((repo / "resolved_200_androzoo.csv").open(encoding="utf-8"))
        if r.get("sha256")
    }

    api_key = load_env_key(repo) if args.download_missing else ""
    if args.download_missing and not api_key:
        print("[!] --download-missing specified but ANDROZOO_API_KEY not found in .env or env", file=sys.stderr)

    results = {}
    t0 = time.time()
    scanned = 0
    missing = []

    for idx, row in enumerate(completed, 1):
        pkg = row["Package"]
        fw = row["Framework"]
        tier = row["Tier"]
        genre = row["Genre"]
        expected_sha = hash_map.get(pkg, "")
        apk_path = apk_dir / f"{pkg}.apk"

        if not apk_path.exists():
            # Also check sha256-named APK fallback
            alt = apk_dir / f"{expected_sha}.apk"
            alt_up = apk_dir / f"{expected_sha.upper()}.apk"
            if alt.exists():
                apk_path = alt
            elif alt_up.exists():
                apk_path = alt_up
            elif args.download_missing and api_key and expected_sha:
                print(f"[{idx}/{len(completed)}] Downloading {pkg} ({fw})...")
                if not download_from_androzoo(expected_sha, apk_path, api_key):
                    missing.append(pkg)
                    continue
            else:
                missing.append(pkg)
                if args.only_cached:
                    continue
                results[pkg] = {
                    "Title": row["Title"],
                    "Tier": tier,
                    "Genre": genre,
                    "Framework": fw,
                    "apk_present": False,
                    "expected_sha256": expected_sha,
                }
                continue

        print(f"[{idx}/{len(completed)}] Scanning {pkg} ({fw})...")
        rec = inspect_apk(apk_path, expected_sha, fw)
        rec.update({
            "Title": row["Title"],
            "Tier": tier,
            "Genre": genre,
            "Framework": fw,
            "Installs": int(row["Installs"]),
        })
        results[pkg] = rec
        scanned += 1

    # Aggregate summary metrics for Table 6
    present_recs = [r for r in results.values() if r.get("apk_present")]
    flutter_recs = [r for r in present_recs if r["Framework"] == "Flutter (Dart)"]
    rn_wv_recs = [r for r in present_recs if r["Framework"] in ("React Native (JS)", "Hybrid WebView")]

    jetpack_ver_counts = Counter(
        r["androidx_security_crypto_version"]
        for r in present_recs
        if r.get("androidx_security_crypto_version")
    )
    flutter_pkg_counts = Counter(
        p for r in flutter_recs for p in r.get("flutter_crypto_packages", [])
    )

    summary = {
        "total_completed_corpus": len(completed),
        "apks_scanned": scanned,
        "apks_missing": len(missing),
        "missing_packages": missing,
        "sha256_mismatches": [k for k, r in results.items() if r.get("apk_present") and r.get("sha256_match") is False],
        "flutter_scanned": len(flutter_recs),
        "flutter_with_notices": sum(1 for r in flutter_recs if r.get("flutter_has_notices")),
        "flutter_with_any_crypto_pkg_notices": sum(1 for r in flutter_recs if r.get("flutter_crypto_packages")),
        "flutter_with_pure_dart_crypto_notices": sum(1 for r in flutter_recs if r.get("flutter_pure_crypto_packages")),
        "flutter_with_secure_storage_pkg_or_dex": sum(
            1 for r in flutter_recs
            if r.get("flutter_has_secure_storage_pkg") or r.get("dex_markers", {}).get("has_flutter_secure_storage_dex")
        ),
        "flutter_with_libapp_crypto_markers": sum(1 for r in flutter_recs if r.get("flutter_libapp_crypto_markers")),
        "flutter_top_crypto_packages": flutter_pkg_counts.most_common(20),
        "rn_webview_scanned": len(rn_wv_recs),
        "rn_webview_with_js_crypto": sum(
            1 for r in rn_wv_recs if r.get("js_crypto_files") or r.get("js_crypto_patterns")
        ),
        "all_with_jetpack_security_manifest": sum(
            1 for r in present_recs if r.get("androidx_security_crypto_version")
        ),
        "all_with_jetpack_security_dex": sum(
            1 for r in present_recs if r.get("dex_markers", {}).get("has_jetpack_security_dex")
        ),
        "all_with_jetpack_security_alpha": sum(
            1 for r in present_recs if r.get("androidx_security_is_alpha")
        ),
        "jetpack_security_versions": dict(jetpack_ver_counts),
        "all_with_tink_dex": sum(1 for r in present_recs if r.get("dex_markers", {}).get("has_tink")),
        "all_with_tink_keyset_mgr": sum(1 for r in present_recs if r.get("dex_markers", {}).get("has_tink_keyset_mgr")),
        "all_with_sqlcipher_dex": sum(1 for r in present_recs if r.get("dex_markers", {}).get("has_sqlcipher_dex")),
        "elapsed_seconds": round(time.time() - t0, 2),
    }

    (out_dir / "archive_forensics_131.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out_dir / "archive_forensics_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Flat CSV
    csv_fields = [
        "Package", "Title", "Tier", "Genre", "Framework", "apk_present", "sha256_match",
        "androidx_security_crypto_version", "androidx_security_is_alpha",
        "has_jetpack_security_dex", "has_tink", "has_flutter_secure_storage_dex",
        "flutter_has_notices", "flutter_pure_crypto_packages", "flutter_crypto_packages",
        "flutter_libapp_crypto_markers", "js_crypto_files_count", "js_crypto_patterns",
    ]
    with (out_dir / "archive_forensics_131.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=csv_fields)
        w.writeheader()
        for pkg, r in results.items():
            dm = r.get("dex_markers", {})
            w.writerow({
                "Package": pkg,
                "Title": r.get("Title", ""),
                "Tier": r.get("Tier", ""),
                "Genre": r.get("Genre", ""),
                "Framework": r.get("Framework", ""),
                "apk_present": r.get("apk_present", False),
                "sha256_match": r.get("sha256_match", ""),
                "androidx_security_crypto_version": r.get("androidx_security_crypto_version") or "",
                "androidx_security_is_alpha": r.get("androidx_security_is_alpha", False),
                "has_jetpack_security_dex": dm.get("has_jetpack_security_dex", False),
                "has_tink": dm.get("has_tink", False),
                "has_flutter_secure_storage_dex": dm.get("has_flutter_secure_storage_dex", False),
                "flutter_has_notices": r.get("flutter_has_notices", False),
                "flutter_pure_crypto_packages": ";".join(r.get("flutter_pure_crypto_packages", [])),
                "flutter_crypto_packages": ";".join(r.get("flutter_crypto_packages", [])),
                "flutter_libapp_crypto_markers": ";".join(r.get("flutter_libapp_crypto_markers", [])),
                "js_crypto_files_count": len(r.get("js_crypto_files", [])),
                "js_crypto_patterns": ";".join(r.get("js_crypto_patterns", [])),
            })

    print("\n=== ARCHIVE FORENSICS SUMMARY ===")
    print(json.dumps(summary, indent=2))
    print(f"[+] Wrote results to {out_dir}")


if __name__ == "__main__":
    main()
