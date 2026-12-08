package io.github.mkduncan.peripherallink;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public final class PeripheralLink implements AutoCloseable {
    private long ctxHandle;
    private final AtomicInteger openChildren = new AtomicInteger(0);

    public static void loadNativeLibrary(String absoluteLibPath) {
        System.load(absoluteLibPath);
    }

    public PeripheralLink() {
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
