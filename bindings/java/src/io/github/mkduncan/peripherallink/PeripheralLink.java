package io.github.mkduncan.peripherallink;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public final class PeripheralLink implements AutoCloseable {
    private static final String EXTRACTION_PREFIX = "peripherallink-jni-";
    private static volatile boolean nativeLoaded = false;
    private long ctxHandle;
    private final AtomicInteger openChildren = new AtomicInteger(0);

    public static synchronized void loadNativeLibrary(String absoluteLibPath) {
        System.load(absoluteLibPath);
        nativeLoaded = true;
    }

    public static synchronized void ensureNativeLoaded() {
        if (nativeLoaded) return;
        String rawOs = System.getProperty("os.name", "");
        String rawArch = System.getProperty("os.arch", "");
        String osLower = rawOs.toLowerCase(Locale.ROOT);
        String archLower = rawArch.toLowerCase(Locale.ROOT);

        String os;
        String libFile;
        if (osLower.contains("win")) {
            os = "windows";
            libFile = "peripherallink_jni.dll";
        } else if (osLower.contains("mac") || osLower.contains("darwin")) {
            os = "macos";
            libFile = "libperipherallink_jni.dylib";
        } else if (osLower.contains("linux")) {
            os = "linux";
            libFile = "libperipherallink_jni.so";
        } else {
            throw new UnsatisfiedLinkError("Unsupported OS for bundled PeripheralLink JNI library: " + rawOs);
        }

        String arch;
        if ("amd64".equals(archLower) || "x86_64".equals(archLower) || "x64".equals(archLower)) {
            arch = "x64";
        } else if ("aarch64".equals(archLower) || "arm64".equals(archLower)) {
            arch = "arm64";
        } else if ("x86".equals(archLower) || "i386".equals(archLower) || "i686".equals(archLower)) {
            arch = "x86";
        } else {
            throw new UnsatisfiedLinkError("Unsupported CPU architecture for bundled PeripheralLink JNI library: " + rawArch);
        }

        String resourcePath = "/META-INF/native/" + os + "-" + arch + "/" + libFile;
        InputStream in = PeripheralLink.class.getResourceAsStream(resourcePath);
        if (in == null) {
            throw new UnsatisfiedLinkError(
                "Bundled native library not found on classpath at " + resourcePath
                + " (call PeripheralLink.loadNativeLibrary(path) or use a jar containing this platform's native library)"
            );
        }
        boolean windows = "windows".equals(os);
        try (InputStream res = in) {
            if (windows) removeUnusedExtractions(libFile);
            Path tmpDir = Files.createTempDirectory(EXTRACTION_PREFIX);
            Path libPath = tmpDir.resolve(libFile);
            try (FileInputStream inUse = extract(res, libPath)) {
                System.load(libPath.toAbsolutePath().toString());
            } finally {
                // Windows keeps a loaded library in place; the next process removes it.
                if (!windows) deleteExtraction(tmpDir, libFile);
            }
            nativeLoaded = true;
        } catch (IOException ex) {
            UnsatisfiedLinkError err = new UnsatisfiedLinkError(
                "Failed to extract bundled PeripheralLink JNI library from " + resourcePath + ": " + ex.getMessage()
            );
            err.initCause(ex);
            throw err;
        }
    }

    /**
     * Copies the library and returns a stream that is already open on it. On Windows, java.io streams do not
     * share a file for deletion, so no other process can take it for a leftover before it is loaded.
     */
    private static FileInputStream extract(InputStream res, Path libPath) throws IOException {
        try (FileOutputStream out = new FileOutputStream(libPath.toFile())) {
            FileInputStream inUse = new FileInputStream(libPath.toFile());
            try {
                byte[] buf = new byte[65536];
                for (int n = res.read(buf); n >= 0; n = res.read(buf)) out.write(buf, 0, n);
            } catch (IOException ex) {
                inUse.close();
                throw ex;
            }
            return inUse;
        }
    }

    /** Deletes the library first: that fails while a process uses it, and then its folder stays too. */
    private static void deleteExtraction(Path dir, String libFile) {
        try {
            Files.delete(dir.resolve(libFile));
            Files.delete(dir);
        } catch (IOException | SecurityException ignored) {
            // In use, already gone, or not ours to delete.
        }
    }

    private static void removeUnusedExtractions(String libFile) {
        Path tmp = Paths.get(System.getProperty("java.io.tmpdir", "."));
        try (DirectoryStream<Path> dirs = Files.newDirectoryStream(tmp, EXTRACTION_PREFIX + "*")) {
            for (Path dir : dirs) deleteExtraction(dir, libFile);
        } catch (IOException | DirectoryIteratorException | SecurityException ignored) {
            // Leftovers cost disk space only; loading must go on.
        }
    }

    public PeripheralLink() {
        ensureNativeLoaded();
        this.ctxHandle = NativeBridge.contextCreate();
    }

    private synchronized long requireCtx() {
        if (ctxHandle == 0) throw new IllegalStateException("PeripheralLink context already closed");
        return ctxHandle;
    }

    public int abiVersion() { return NativeBridge.abiVersion(); }
    public String sdkVersion() { return NativeBridge.sdkVersion(); }
    public void loadPlugin(String pluginPath) { NativeBridge.loadPlugin(requireCtx(), pluginPath); }
    public String discoverDevicesJson() { return NativeBridge.discoverJson(requireCtx()); }
    public String pollDiagnosticsJson(int maxEvents) { return NativeBridge.pollDiagnosticsJson(requireCtx(), maxEvents); }

    public DeviceHandle connect(String uri, int timeoutMs) {
        long ctx = requireCtx();
        long h = NativeBridge.connectUri(ctx, uri, timeoutMs);
        openChildren.incrementAndGet();
        return new DeviceHandle(this, ctx, h);
    }

    void onChildClosed() {
        openChildren.decrementAndGet();
    }

    @Override
    public synchronized void close() {
        if (ctxHandle != 0) {
            if (openChildren.get() > 0) {
                throw new IllegalStateException("Close all open DeviceHandle/SessionHandle instances before closing PeripheralLink context");
            }
            NativeBridge.contextDestroy(ctxHandle);
            ctxHandle = 0;
        }
    }

    public static final class DeviceHandle implements AutoCloseable {
        private final PeripheralLink owner;
        private final long ctxHandle;
        private final ReentrantReadWriteLock ioLock = new ReentrantReadWriteLock();
        private long devHandle;

        DeviceHandle(PeripheralLink owner, long ctx, long dev) {
            this.owner = owner;
            this.ctxHandle = ctx;
            this.devHandle = dev;
        }

        private long requireDevLocked() {
            if (devHandle == 0) throw new IllegalStateException("DeviceHandle already closed");
            return devHandle;
        }

        public SessionHandle openSession(String profileId) {
            ioLock.readLock().lock();
            try {
                long d = requireDevLocked();
                long s = NativeBridge.sessionCreate(ctxHandle, d, profileId);
                owner.openChildren.incrementAndGet();
                return new SessionHandle(owner, s);
            } finally {
                ioLock.readLock().unlock();
            }
        }

        public OutputStream getOutputStream(final int timeoutMs) {
            return new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte)b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (b == null) throw new NullPointerException("buffer is null");
                    if (off < 0 || len < 0 || off + len > b.length) throw new IndexOutOfBoundsException();
                    int sent = 0;
                    while (sent < len) {
                        int n;
                        ioLock.readLock().lock();
                        try {
                            n = NativeBridge.streamWrite(requireDevLocked(), b, off + sent, len - sent, timeoutMs);
                        } catch (PeripheralLinkException ex) {
                            throw new IOException(ex.getMessage(), ex);
                        } finally {
                            ioLock.readLock().unlock();
                        }
                        if (n <= 0) throw new IOException("Stalled stream write");
                        sent += n;
                    }
                }
            };
        }

        public InputStream getInputStream(final int timeoutMs) {
            return new InputStream() {
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    int n = read(one, 0, 1);
                    return n <= 0 ? -1 : (one[0] & 0xFF);
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    if (b == null) throw new NullPointerException("buffer is null");
                    if (off < 0 || len < 0 || off + len > b.length) throw new IndexOutOfBoundsException();
                    if (len == 0) return 0;
                    ioLock.readLock().lock();
                    try {
                        return NativeBridge.streamRead(requireDevLocked(), b, off, len, timeoutMs);
                    } catch (PeripheralLinkException ex) {
                        throw new IOException(ex.getMessage(), ex);
                    } finally {
                        ioLock.readLock().unlock();
                    }
                }
            };
        }

        public String bleProvisionSetConfig(String ssid, String passphrase, int securityType, int timeoutMs) {
            ioLock.readLock().lock();
            try {
                return NativeBridge.bleProvSetConfig(requireDevLocked(), ssid, passphrase, securityType, timeoutMs);
            } finally {
                ioLock.readLock().unlock();
            }
        }

        @Override
        public void close() {
            ioLock.writeLock().lock();
            try {
                if (devHandle != 0) {
                    NativeBridge.deviceClose(devHandle);
                    devHandle = 0;
                    owner.onChildClosed();
                }
            } finally {
                ioLock.writeLock().unlock();
            }
        }
    }

    public static final class SessionHandle implements AutoCloseable {
        private final PeripheralLink owner;
        private final ReentrantReadWriteLock ioLock = new ReentrantReadWriteLock();
        private long sessHandle;
        SessionHandle(PeripheralLink owner, long s) { this.owner = owner; this.sessHandle = s; }

        public String sendCommand(String cmd, boolean idempotent, int timeoutMs) {
            ioLock.readLock().lock();
            try {
                if (sessHandle == 0) throw new IllegalStateException("SessionHandle already closed");
                return NativeBridge.sessionCommand(sessHandle, cmd, idempotent, timeoutMs);
            } finally {
                ioLock.readLock().unlock();
            }
        }

        @Override
        public void close() {
            ioLock.writeLock().lock();
            try {
                if (sessHandle != 0) {
                    NativeBridge.sessionDestroy(sessHandle);
                    sessHandle = 0;
                    owner.onChildClosed();
                }
            } finally {
                ioLock.writeLock().unlock();
            }
        }
    }
}
