# R8 / ProGuard rules for libddrc_webpki_jni.so. Ship them with the AAR as
# consumer rules. The native code finds both methods by name and signature,
# so R8 must keep and not rename them.
-keepclasseswithmembernames,includedescriptorclasses class com.datadog.android.flags.internal.signing.RustVerifier {
    native <methods>;
}
-keep class com.datadog.android.flags.internal.signing.RustVerifier {
    static boolean p256Verify(byte[], byte[], byte[]);
    static native int nativeVerify(byte[], byte[], byte[], long, byte[], byte[]);
}
