/*
 * Copyright 2026-Present Datadog, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.datadog.android.flags.internal.signing;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.List;

/**
 * Host JVM test of libddrc_webpki_jni: the same declarations as the SDK
 * class. Usage: RustVerifier <path to the .so> <cases file>.
 */
public final class RustVerifier {
    static native int nativeVerify(byte[] roots, byte[] certs, byte[] host,
            long nowUnixSeconds, byte[] payload, byte[] envelope);

    static int calls;

    /** ECDSA P-256 SHA-256. point: uncompressed SEC1; signature: ASN.1 DER. */
    static boolean p256Verify(byte[] point, byte[] message, byte[] signature) {
        calls++;
        try {
            if (point.length != 65 || point[0] != 4) {
                return false;
            }
            AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
            p.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = p.getParameterSpec(ECParameterSpec.class);
            ECPoint w = new ECPoint(new BigInteger(1, Arrays.copyOfRange(point, 1, 33)),
                    new BigInteger(1, Arrays.copyOfRange(point, 33, 65)));
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, spec));
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(key);
            s.update(message);
            return s.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }

    public static void main(String[] args) throws Exception {
        System.load(Path.of(args[0]).toAbsolutePath().toString());
        List<String> lines = Files.readAllLines(Path.of(args[1]));
        int failed = 0;
        for (String line : lines) {
            String[] f = line.split("\\|", -1);
            int want = Integer.parseInt(f[6]);
            int got = nativeVerify(hex(f[0]), hex(f[1]), hex(f[2]), Long.parseLong(f[3]), hex(f[4]), hex(f[5]));
            if (got != want) {
                failed++;
                System.out.println("FAIL: want " + want + ", got " + got);
            }
        }
        // Argument checks: a NULL array and a clock in milliseconds are invalid arguments (18).
        String[] f = lines.get(0).split("\\|", -1);
        int nul = nativeVerify(null, hex(f[1]), hex(f[2]), Long.parseLong(f[3]), hex(f[4]), hex(f[5]));
        int ms = nativeVerify(hex(f[0]), hex(f[1]), hex(f[2]), System.currentTimeMillis(), hex(f[4]), hex(f[5]));
        if (nul != 18 || ms != 18) {
            failed++;
            System.out.println("FAIL: null=" + nul + " ms=" + ms + ", want 18 and 18");
        }
        System.out.println("jni: " + (lines.size() - failed) + " of " + lines.size() + " cases, "
                + calls + " callback calls, argument checks " + (nul == 18 && ms == 18 ? "ok" : "failed"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
