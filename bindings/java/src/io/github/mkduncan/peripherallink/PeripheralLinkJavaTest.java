package io.github.mkduncan.peripherallink;

import java.nio.charset.StandardCharsets;

public final class PeripheralLinkJavaTest {
    public static void main(String[] args) throws Exception {
        String loadedFrom = "bundled_jar";
        String pluginPath = null;
        if (args.length >= 1 && "--bundled".equals(args[0])) {
            if (args.length >= 2) pluginPath = args[1];
        } else if (args.length >= 1) {
            PeripheralLink.loadNativeLibrary(args[0]);
            loadedFrom = "explicit_path";
            if (args.length >= 2) pluginPath = args[1];
        }
        try (PeripheralLink pl = new PeripheralLink()) {
            if (pl.abiVersion() != 1) throw new AssertionError("Expected C ABI v1");
            String discovered = pl.discoverDevicesJson();
            if (!discovered.contains("PL-REF-LP1")) throw new AssertionError("Discovery missing PL-REF-LP1");

            // 1. Typed session command over Serial & TCP
            try (PeripheralLink.DeviceHandle dev = pl.connect("sim-tcp:192.0.2.10:9100", 1000);
                 PeripheralLink.SessionHandle sess = dev.openSession("pl-ref-lp1")) {
                String id = sess.sendCommand("@ID?", true, 1000);
                if (!id.contains("PL-REF-LP1")) throw new AssertionError("Bad @ID?: " + id);
                String ok = sess.sendCommand("@SET media.darkness=17", false, 1000);
                if (!ok.contains("OK media.darkness=17")) throw new AssertionError("Bad @SET: " + ok);
            }

            // 2. Java InputStream/OutputStream over USB Printer Class + OOB bounds checks
            try (PeripheralLink.DeviceHandle usb = pl.connect("sim-usb:usbprint:ref-lp1", 1000)) {
                byte[] cmd = "@GET media.darkness\r\n".getBytes(StandardCharsets.UTF_8);
                boolean caughtWriteOob = false;
                try {
                    usb.getOutputStream(1000).write(cmd, cmd.length, 4);
                } catch (IndexOutOfBoundsException expected) {
                    caughtWriteOob = true;
                }
                if (!caughtWriteOob) throw new AssertionError("Expected IndexOutOfBoundsException on OOB write");
                usb.getOutputStream(1000).write(cmd);
                byte[] buf = new byte[256];
                boolean caughtReadOob = false;
                try {
                    usb.getInputStream(1000).read(buf, -1, 10);
                } catch (IndexOutOfBoundsException expected) {
                    caughtReadOob = true;
                }
                if (!caughtReadOob) throw new AssertionError("Expected IndexOutOfBoundsException on OOB read");
                int n = usb.getInputStream(1000).read(buf, 0, buf.length);
                String reply = new String(buf, 0, Math.max(0, n), StandardCharsets.UTF_8);
                if (!reply.contains("media.darkness=17")) throw new AssertionError("USB stream mismatch: " + reply);
            }

            // 3. BLE Wi-Fi Provisioning via JNI
            try (PeripheralLink.DeviceHandle ble = pl.connect("ble:02:50:4C:00:00:01", 1000)) {
                String provStatus = ble.bleProvisionSetConfig("JavaTestSSID", "ephemeral-pw", 3, 1000);
                if (!provStatus.contains("\"connected\":true")) throw new AssertionError("BLE prov failed: " + provStatus);
            }

            // 4. Optional dynamic out-of-tree RFC 2217 plugin test from Java!
            if (pluginPath != null) {
                pl.loadPlugin(pluginPath);
                try (PeripheralLink.DeviceHandle rfc = pl.connect("sim-rfc2217:192.0.2.10:2217@115200,8N1,none", 1000);
                     PeripheralLink.SessionHandle rsess = rfc.openSession("pl-ref-lp1")) {
                    String rid = rsess.sendCommand("@ID?", true, 1000);
                    if (!rid.contains("PL-REF-LP1")) throw new AssertionError("RFC2217 from Java failed: " + rid);
                }
            }

            // 5. Close DeviceHandle BEFORE SessionHandle: must not UAF/crash JVM
            PeripheralLink.DeviceHandle earlyDev = pl.connect("sim-tcp:192.0.2.10:9100", 1000);
            PeripheralLink.SessionHandle lateSess = earlyDev.openSession("pl-ref-lp1");
            earlyDev.close();
            boolean caughtClosed = false;
            try {
                lateSess.sendCommand("@ID?", true, 500);
            } catch (PeripheralLinkException expected) {
                caughtClosed = true;
            }
            lateSess.close();
            if (!caughtClosed) throw new AssertionError("Expected PeripheralLinkException after DeviceHandle closed before SessionHandle");

            // 6. Diagnostics ring-buffer polling
            String diag = pl.pollDiagnosticsJson(32);
            if (!diag.startsWith("[")) throw new AssertionError("Invalid diagnostics JSON");
            System.out.println("JAVA_JNI_8PLUS_TEST_PASSED (SDK=" + pl.sdkVersion() + ", ABI=v" + pl.abiVersion()
                + ", loaded_from=" + loadedFrom
                + ", java.version=" + System.getProperty("java.version")
                + ", java.vendor=" + System.getProperty("java.vendor")
                + ", os.arch=" + System.getProperty("os.arch") + ")");
        }
    }
}
