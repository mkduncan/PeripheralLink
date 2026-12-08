package io.github.mkduncan.peripherallink;

final class NativeBridge {
    static native int abiVersion();
    static native String sdkVersion();
    static native long contextCreate();
    static native void contextDestroy(long ctx);
    static native void loadPlugin(long ctx, String path);
    static native String discoverJson(long ctx);
    static native long connectUri(long ctx, String uri, int timeoutMs);
    static native void deviceClose(long dev);
    static native int streamWrite(long dev, byte[] data, int off, int len, int timeoutMs);
    static native int streamRead(long dev, byte[] buf, int off, int len, int timeoutMs);
    static native long sessionCreate(long ctx, long dev, String profileId);
    static native void sessionDestroy(long sess);
    static native String sessionCommand(long sess, String cmd, boolean idempotent, int timeoutMs);
    static native String bleProvSetConfig(long dev, String ssid, String passphrase, int securityType, int timeoutMs);
    static native String pollDiagnosticsJson(long ctx, int maxEvents);
}
