Java.perform(function () {
    var Thread = Java.use('java.lang.Thread');
    var Cipher = Java.use('javax.crypto.Cipher');
    var MessageDigest = Java.use('java.security.MessageDigest');
    var IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
    var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
    var seenIVs = {};

    function getAppStackFrames() {
        var trace = Thread.currentThread().getStackTrace();
        var frames = [];
        for (var i = 2; i < trace.length && frames.length < 8; i++) {
            var cls = trace[i].getClassName();
            if (!cls.startsWith("java.") && !cls.startsWith("javax.") &&
                !cls.startsWith("android.") && !cls.startsWith("com.android.") &&
                !cls.startsWith("dalvik.")) {
                frames.push(cls + "." + trace[i].getMethodName() + ":" + trace[i].getLineNumber());
            }
        }
        return frames;
    }

    function toHex(byteArray) {
        if (!byteArray) return "";
        var hex = "";
        var len = Math.min(byteArray.length, 32);
        for (var i = 0; i < len; i++) {
            hex += ("0" + (byteArray[i] & 0xFF).toString(16)).slice(-2);
        }
        return hex;
    }

    // 1. Hook Cipher.getInstance (CWE-327)
    Cipher.getInstance.overload('java.lang.String').implementation = function (transformation) {
        var frames = getAppStackFrames();
        var upper = (transformation || "").toUpperCase();
        var isWeak = (
            upper === "AES" || upper.indexOf("/ECB") !== -1 ||
            upper.startsWith("DES") || upper.startsWith("RC2") ||
            upper.startsWith("RC4") || upper.startsWith("BLOWFISH")
        );
        send({
            api: "Cipher.getInstance",
            cwe: isWeak ? "CWE-327" : "SAFE_CIPHER",
            algo: transformation,
            detail: isWeak ? "Weak/Deterministic Cipher Transformation" : "Standard Cipher",
            frames: frames
        });
        return this.getInstance(transformation);
    };

    Cipher.getInstance.overload('java.lang.String', 'java.lang.String').implementation = function (transformation, provider) {
        var frames = getAppStackFrames();
        var upper = (transformation || "").toUpperCase();
        var isWeak = (
            upper === "AES" || upper.indexOf("/ECB") !== -1 ||
            upper.startsWith("DES") || upper.startsWith("RC2") ||
            upper.startsWith("RC4") || upper.startsWith("BLOWFISH")
        );
        send({
            api: "Cipher.getInstance",
            cwe: isWeak ? "CWE-327" : "SAFE_CIPHER",
            algo: transformation + " (" + provider + ")",
            detail: isWeak ? "Weak/Deterministic Cipher Transformation" : "Standard Cipher",
            frames: frames
        });
        return this.getInstance(transformation, provider);
    };

    // 2. Hook MessageDigest.getInstance (CWE-328)
    MessageDigest.getInstance.overload('java.lang.String').implementation = function (algo) {
        var frames = getAppStackFrames();
        var upper = (algo || "").toUpperCase().replace("-", "");
        var isWeak = (upper === "MD2" || upper === "MD5" || upper === "SHA1" || upper === "SHA");
        send({
            api: "MessageDigest.getInstance",
            cwe: isWeak ? "CWE-328" : "SAFE_HASH",
            algo: algo,
            detail: isWeak ? "Collision-Prone Digest Invoked at Runtime" : "Strong Digest",
            frames: frames
        });
        return this.getInstance(algo);
    };

    // 3. Hook IvParameterSpec(byte[]) and Cipher.init(opmode, Key, AlgorithmParameterSpec) (CWE-329)
    IvParameterSpec.$init.overload('[B').implementation = function (ivBytes) {
        var frames = getAppStackFrames();
        var hexIV = toHex(ivBytes);
        var isAllZero = /^0+$/.test(hexIV) && hexIV.length >= 16;
        send({
            api: "IvParameterSpec.<init>",
            cwe: isAllZero ? "CWE-329" : "IV_OBSERVED",
            algo: "IV[" + (ivBytes ? ivBytes.length : 0) + "B]",
            detail: isAllZero ? "All-Zero Static IV (" + hexIV + ")" : "IV=" + hexIV,
            frames: frames
        });
        return this.$init(ivBytes);
    };

    Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec').implementation = function (opmode, key, params) {
        var frames = getAppStackFrames();
        if (opmode === 1 && params !== null && params.$className === 'javax.crypto.spec.IvParameterSpec') {
            var ivSpec = Java.cast(params, IvParameterSpec);
            var hexIV = toHex(ivSpec.getIV());
            seenIVs[hexIV] = (seenIVs[hexIV] || 0) + 1;
            if (seenIVs[hexIV] > 1) {
                send({
                    api: "Cipher.init(ENCRYPT_MODE)",
                    cwe: "CWE-329",
                    algo: this.getAlgorithm(),
                    detail: "Encryption-Side Static IV Reuse (" + hexIV + ")",
                    frames: frames
                });
            }
        }
        return this.init(opmode, key, params);
    };

    // 4. Hook SecretKeySpec(byte[], String) (RAM Key Inventory — distinct from hardcoded-key CWE)
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function (keyBytes, algo) {
        var frames = getAppStackFrames();
        var keyLen = keyBytes ? (keyBytes.length * 8) : 0;
        send({
            api: "SecretKeySpec.<init>",
            cwe: "RAM_KEY_INVENTORY",
            algo: algo + " (" + keyLen + "-bit)",
            detail: "Software SecretKeySpec instantiated in RAM",
            frames: frames
        });
        return this.$init(keyBytes, algo);
    };
});
