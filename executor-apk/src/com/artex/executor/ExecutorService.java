package com.artex.executor;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.system.Os;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class ExecutorService extends Service {
    private static final String TAG = "ArtexExecutor";
    private static final String CHANNEL_ID = "artex_executor_channel";
    private static final int NOTIF_ID = 7461;

    public static final String ACTION_START = "com.artex.executor.START";
    public static final String ACTION_STOP = "com.artex.executor.STOP";
    public static final String ACTION_INSTALL_ROOTFS = "com.artex.executor.INSTALL_ROOTFS";
    public static final String ACTION_RESET_WORKSPACE = "com.artex.executor.RESET_WORKSPACE";
    public static final String ACTION_RESET_ROOTFS = "com.artex.executor.RESET_ROOTFS";
    public static final String ACTION_STAGE_FILE = "com.artex.executor.STAGE_FILE";
    public static final String ACTION_INSTALL_MODULE = "com.artex.executor.INSTALL_MODULE";
    public static final String ACTION_REMOVE_MODULE = "com.artex.executor.REMOVE_MODULE";

    private static volatile boolean running = false;
    private static volatile String lastStatus = "idle";
    private static volatile String lastListen = "127.0.0.1:7461";

    private Process daemonProc;
    private String activeListen = "";
    private String activeKeyHash = "";
    private volatile boolean installingRootfs = false;
    private PowerManager.WakeLock wakeLock;

    public static boolean isRunning() {
        return running;
    }

    public static String getLastStatus() {
        return lastStatus;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null && intent.getAction() != null ? intent.getAction() : ACTION_START;

        if (ACTION_STOP.equals(action)) {
            stopDaemon();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }

        if (ACTION_RESET_WORKSPACE.equals(action)) {
            stopDaemon();
            deleteRecursive(new File(getFilesDir(), "workspace"));
            lastStatus = "workspace_reset";
            Log.i(TAG, "Executor workspace reset cleanly");
            return START_NOT_STICKY;
        }

        if (ACTION_RESET_ROOTFS.equals(action)) {
            startForegroundCompat(buildNotification("Resetting verified Debian rootfs..."));
            acquireWakeLock();
            new Thread(this::resetRootfsFromVerifiedArchive, "artex-reset-rootfs").start();
            return START_STICKY;
        }

        if (ACTION_STAGE_FILE.equals(action)) {
            String urlStr = intent != null ? intent.getStringExtra("url") : null;
            String relPath = intent != null ? intent.getStringExtra("rel_path") : null;
            if (urlStr != null && relPath != null) {
                new Thread(() -> stageFileIntoWorkspace(urlStr, relPath), "artex-stage-file").start();
            }
            return START_STICKY;
        }

        if (ACTION_INSTALL_MODULE.equals(action)) {
            String modId = intent != null ? intent.getStringExtra("module_id") : null;
            String urlStr = intent != null ? intent.getStringExtra("url") : null;
            String sha256 = intent != null ? intent.getStringExtra("sha256") : null;
            if (modId != null && urlStr != null && sha256 != null) {
                startForegroundCompat(buildNotification("Installing module " + modId + "..."));
                acquireWakeLock();
                new Thread(() -> installModuleArchive(modId, urlStr, sha256), "artex-install-mod").start();
            }
            return START_STICKY;
        }

        if (ACTION_REMOVE_MODULE.equals(action)) {
            String modId = intent != null ? intent.getStringExtra("module_id") : null;
            if (modId != null) {
                new Thread(() -> removeModule(modId), "artex-remove-mod").start();
            }
            return START_STICKY;
        }

        if (intent != null && intent.hasExtra("key_hex")) {
            String keyHex = intent.getStringExtra("key_hex");
            if (keyHex != null && keyHex.trim().length() >= 32) {
                File keyFile = new File(getFilesDir(), "exec.key");
                // ExecutorService is protected by signature-level CONTROL_EXECUTOR permission,
                // so only com.artex.app (same signing cert) can reach here and sync the shared key.
                writePrivateFile(keyFile, keyHex.trim());
                Log.i(TAG, "Synchronized executor key file at " + keyFile.getAbsolutePath());
            }
        }

        String listen = (intent != null && intent.getStringExtra("listen") != null)
                ? intent.getStringExtra("listen")
                : lastListen;
        lastListen = listen;

        if (ACTION_INSTALL_ROOTFS.equals(action)) {
            String urlStr = intent != null ? intent.getStringExtra("url") : null;
            String sha256 = intent != null ? intent.getStringExtra("sha256") : null;
            startForegroundCompat(buildNotification("Installing verified Debian rootfs..."));
            acquireWakeLock();
            new Thread(() -> installRootfsAndStart(urlStr, sha256, listen), "artex-install-rootfs").start();
            return START_STICKY;
        }

        // Auto-provision or upgrade Debian 12 pentest toolbox if rootfs is missing OR if the
        // bundled SHA-256 changed after an ARTEX APK update. /workspace and cached modules stay intact!
        File rootfsBash = new File(getFilesDir(), "rootfs/bin/bash");
        File rootfsShaFile = new File(getFilesDir(), "rootfs.sha256");
        String savedSha = "";
        if (rootfsShaFile.exists()) {
            try {
                savedSha = readFileTrimmed(rootfsShaFile).toLowerCase(Locale.ROOT);
            } catch (Exception ignored) {
            }
        }
        String autoUrl = intent != null ? intent.getStringExtra("rootfs_url") : null;
        String autoSha = intent != null ? intent.getStringExtra("rootfs_sha256") : null;
        boolean needsRootfsProvision = !rootfsBash.exists()
                || (autoSha != null && autoSha.trim().length() == 64
                    && !autoSha.trim().toLowerCase(Locale.ROOT).equals(savedSha));
        if (needsRootfsProvision && autoUrl != null && autoSha != null) {
            startForegroundCompat(buildNotification(rootfsBash.exists()
                    ? "Updating Debian 12 toolbox (preserving workspace & modules)..."
                    : "Provisioning Debian 12 pentest toolbox..."));
            acquireWakeLock();
            if (!installingRootfs) {
                new Thread(() -> installRootfsAndStart(autoUrl, autoSha, listen), "artex-auto-rootfs").start();
            }
            return START_STICKY;
        }

        startForegroundCompat(buildNotification("Running on " + listen + " (UID " + android.os.Process.myUid() + ")"));
        acquireWakeLock();
        startDaemon(listen);
        return START_STICKY;
    }

    private void startForegroundCompat(Notification notif) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, notif);
        }
    }

    private void installRootfsAndStart(String urlStr, String expectedSha256, String listen) {
        if (installingRootfs) {
            Log.i(TAG, "Rootfs installation already in progress, ignoring duplicate request");
            return;
        }
        installingRootfs = true;
        if (urlStr == null || expectedSha256 == null || expectedSha256.trim().length() != 64) {
            lastStatus = "rootfs_error:missing_url_or_sha256";
            Log.e(TAG, "INSTALL_ROOTFS requires loopback url and 64-hex sha256");
            installingRootfs = false;
            return;
        }
        String wantHash = expectedSha256.trim().toLowerCase(Locale.ROOT);
        try {
            URI uri = URI.create(urlStr);
            String host = uri.getHost();
            if (!"127.0.0.1".equals(host) && !"localhost".equals(host)) {
                lastStatus = "rootfs_error:non_loopback_url_refused";
                Log.e(TAG, "Refused non-loopback rootfs URL: " + urlStr);
                return;
            }
            stopDaemon();
            File tmpTar = new File(getFilesDir(), "rootfs.tar.gz.part");
            File finalTar = new File(getFilesDir(), "rootfs.tar.gz");
            File shaFile = new File(getFilesDir(), "rootfs.sha256");

            lastStatus = "downloading_rootfs";
            Log.i(TAG, "Downloading rootfs from " + urlStr);
            HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(120000);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long total = 0;
            try (InputStream in = conn.getInputStream();
                 FileOutputStream out = new FileOutputStream(tmpTar)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                    out.write(buf, 0, n);
                    total += n;
                }
            } finally {
                conn.disconnect();
            }

            String gotHash = toHex(md.digest());
            if (!wantHash.equals(gotHash)) {
                tmpTar.delete();
                lastStatus = "rootfs_error:sha256_mismatch";
                Log.e(TAG, "Rootfs SHA-256 mismatch! want=" + wantHash + " got=" + gotHash);
                return;
            }
            if (finalTar.exists()) finalTar.delete();
            if (!tmpTar.renameTo(finalTar)) {
                lastStatus = "rootfs_error:rename_failed";
                return;
            }
            writePrivateFile(shaFile, wantHash + "\n");
            Log.i(TAG, "Rootfs downloaded & SHA-256 verified (" + total + " bytes)");

            if (!extractRootfsArchive(finalTar)) {
                return;
            }
            startDaemon(listen);
        } catch (Exception e) {
            lastStatus = "rootfs_error:" + e.getMessage();
            Log.e(TAG, "Failed to install rootfs", e);
        } finally {
            installingRootfs = false;
        }
    }

    private void resetRootfsFromVerifiedArchive() {
        File tar = new File(getFilesDir(), "rootfs.tar.gz");
        File shaFile = new File(getFilesDir(), "rootfs.sha256");
        if (!tar.exists() || !shaFile.exists()) {
            lastStatus = "reset_error:no_saved_rootfs";
            return;
        }
        try {
            stopDaemon();
            String want = readFileTrimmed(shaFile).toLowerCase(Locale.ROOT);
            String got = sha256File(tar);
            if (!want.equals(got)) {
                lastStatus = "reset_error:archive_sha256_mismatch";
                Log.e(TAG, "Saved rootfs archive failed SHA-256 verification!");
                return;
            }
            if (extractRootfsArchive(tar)) {
                startDaemon(lastListen);
            }
        } catch (Exception e) {
            lastStatus = "reset_error:" + e.getMessage();
            Log.e(TAG, "Reset rootfs failed", e);
        }
    }

    private boolean extractRootfsArchive(File tarFile) throws Exception {
        File rootfs = new File(getFilesDir(), "rootfs");
        lastStatus = "extracting_rootfs";
        Log.i(TAG, "Clearing & extracting rootfs into " + rootfs.getAbsolutePath());
        deleteRecursive(rootfs);
        rootfs.mkdirs();

        // Extract using system toybox tar (handles symlinks & permissions cleanly).
        ProcessBuilder pb = new ProcessBuilder(
                "/system/bin/tar", "-xzf", tarFile.getAbsolutePath(),
                "-C", rootfs.getAbsolutePath(), "--no-same-owner");
        pb.redirectErrorStream(true);
        Process p = pb.start();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = br.readLine()) != null) {
                Log.i(TAG, "[tar] " + line);
            }
        }
        int rc = p.waitFor();
        if (rc != 0) {
            lastStatus = "rootfs_error:tar_exit_" + rc;
            Log.e(TAG, "tar extraction failed with rc=" + rc);
            return false;
        }
        File bash = new File(rootfs, "bin/bash");
        if (!bash.exists()) {
            lastStatus = "rootfs_error:missing_bin_bash";
            Log.e(TAG, "Extracted rootfs missing /bin/bash");
            return false;
        }
        // Ensure /usr/local/bin/python -> /usr/bin/python3 for tools like sqlmap (#!/usr/bin/env python)
        try {
            File pyLink = new File(rootfs, "usr/local/bin/python");
            if (!pyLink.exists()) {
                File parent = pyLink.getParentFile();
                if (parent != null) parent.mkdirs();
                Os.symlink("/usr/bin/python3", pyLink.getAbsolutePath());
            }
        } catch (Exception e) {
            Log.w(TAG, "Could not create python symlink in rootfs: " + e.getMessage());
        }
        Log.i(TAG, "Debian 12 rootfs extracted successfully!");
        reapplyCachedModules(rootfs);
        return true;
    }

    private void reapplyCachedModules(File rootfs) {
        File modDir = new File(getFilesDir(), "modules");
        File[] files = modDir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (!f.getName().endsWith(".tar.gz")) continue;
            String modId = f.getName().substring(0, f.getName().length() - ".tar.gz".length());
            File shaFile = new File(modDir, modId + ".sha256");
            try {
                if (!shaFile.exists()) continue;
                String want = readFileTrimmed(shaFile).toLowerCase(Locale.ROOT);
                String got = sha256File(f);
                if (!want.equals(got)) {
                    Log.e(TAG, "Cached module " + modId + " failed SHA-256 check, skipping");
                    continue;
                }
                extractTarIntoDir(f, rootfs);
                Log.i(TAG, "Re-applied cached module " + modId + " into fresh rootfs");
            } catch (Exception e) {
                Log.e(TAG, "Failed re-applying module " + modId, e);
            }
        }
    }

    private void installModuleArchive(String modId, String urlStr, String expectedSha256) {
        if (!modId.matches("^[a-zA-Z0-9._-]+$") || expectedSha256.trim().length() != 64) {
            lastStatus = "module_error:invalid_params";
            return;
        }
        String wantHash = expectedSha256.trim().toLowerCase(Locale.ROOT);
        try {
            URI uri = URI.create(urlStr);
            String host = uri.getHost();
            if (!"127.0.0.1".equals(host) && !"localhost".equals(host)) {
                lastStatus = "module_error:non_loopback_refused";
                return;
            }
            File modDir = new File(getFilesDir(), "modules");
            modDir.mkdirs();
            File tmpTar = new File(modDir, modId + ".tar.gz.part");
            File finalTar = new File(modDir, modId + ".tar.gz");
            File shaFile = new File(modDir, modId + ".sha256");

            lastStatus = "downloading_module:" + modId;
            HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(180000);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long total = 0;
            try (InputStream in = conn.getInputStream();
                 FileOutputStream out = new FileOutputStream(tmpTar)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                    out.write(buf, 0, n);
                    total += n;
                }
            } finally {
                conn.disconnect();
            }
            String gotHash = toHex(md.digest());
            if (!wantHash.equals(gotHash)) {
                tmpTar.delete();
                lastStatus = "module_error:sha256_mismatch:" + modId;
                Log.e(TAG, "Module " + modId + " SHA-256 mismatch! want=" + wantHash + " got=" + gotHash);
                return;
            }
            if (finalTar.exists()) finalTar.delete();
            tmpTar.renameTo(finalTar);
            writePrivateFile(shaFile, wantHash + "\n");

            File rootfs = new File(getFilesDir(), "rootfs");
            lastStatus = "extracting_module:" + modId;
            if (!extractTarIntoDir(finalTar, rootfs)) {
                lastStatus = "module_error:tar_failed:" + modId;
                return;
            }
            File markerDir = new File(getFilesDir(), "workspace/.artex-modules");
            markerDir.mkdirs();
            writePrivateFile(new File(markerDir, modId + ".installed"), wantHash + "\n");
            lastStatus = "module_installed:" + modId;
            Log.i(TAG, "Module " + modId + " installed cleanly (" + total + " bytes)");
        } catch (Exception e) {
            lastStatus = "module_error:" + e.getMessage();
            Log.e(TAG, "Module install failed: " + modId, e);
        }
    }

    private void removeModule(String modId) {
        if (!modId.matches("^[a-zA-Z0-9._-]+$")) return;
        File modDir = new File(getFilesDir(), "modules");
        new File(modDir, modId + ".tar.gz").delete();
        new File(modDir, modId + ".sha256").delete();
        File rootfs = new File(getFilesDir(), "rootfs");
        if ("apk-studio".equals(modId)) {
            deleteRecursive(new File(rootfs, "opt/jdk25"));
            new File(rootfs, "opt/jdk").delete();
            deleteRecursive(new File(rootfs, "opt/jadx"));
            deleteRecursive(new File(rootfs, "opt/apktool"));
            deleteRecursive(new File(rootfs, "opt/android-sdk"));
        } else if ("ghidra-arm64".equals(modId)) {
            deleteRecursive(new File(rootfs, "opt/ghidra"));
        }
        new File(getFilesDir(), "workspace/.artex-modules/" + modId + ".installed").delete();
        lastStatus = "module_removed:" + modId;
        Log.i(TAG, "Removed module " + modId);
    }

    private boolean extractTarIntoDir(File tarFile, File dstDir) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(
                "/system/bin/tar", "-xzf", tarFile.getAbsolutePath(),
                "-C", dstDir.getAbsolutePath(), "--no-same-owner");
        pb.redirectErrorStream(true);
        Process p = pb.start();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = br.readLine()) != null) {
                Log.i(TAG, "[mod-tar] " + line);
            }
        }
        return p.waitFor() == 0;
    }

    private synchronized void startDaemon(String listen) {
        File keyFile = new File(getFilesDir(), "exec.key");
        if (!keyFile.exists()) {
            lastStatus = "missing_key";
            Log.e(TAG, "Cannot start executor: missing " + keyFile.getAbsolutePath());
            return;
        }
        String keyHash = "";
        try {
            keyHash = sha256File(keyFile);
        } catch (Exception ignored) {
        }
        // Idempotent start: if the PRoot daemon is already alive with the exact same
        // listen address and key, keep it running so Control Plane restarts never race.
        if (daemonProc != null && daemonProc.isAlive()
                && listen.equals(activeListen) && keyHash.equals(activeKeyHash)) {
            Log.i(TAG, "Executor daemon already alive for " + listen + " (keeping running)");
            return;
        }
        stopDaemon();
        activeListen = listen;
        activeKeyHash = keyHash;

        File workspace = new File(getFilesDir(), "workspace");
        File tmpDir = new File(getFilesDir(), "tmp");
        workspace.mkdirs();
        tmpDir.mkdirs();

        String nativeDir = getApplicationInfo().nativeLibraryDir;
        String binPath = nativeDir + "/libartex_executor.so";
        String prootPath = nativeDir + "/libproot.so";
        String loaderPath = nativeDir + "/libproot_loader.so";
        String loader32Path = nativeDir + "/libproot_loader32.so";

        if (!new File(binPath).exists()) {
            lastStatus = "missing_binary:" + binPath;
            Log.e(TAG, "Executor binary not found at " + binPath);
            return;
        }

        File rootfs = new File(getFilesDir(), "rootfs");
        boolean useProot = new File(rootfs, "bin/bash").exists() && new File(prootPath).exists();

        try {
            List<String> cmd = new ArrayList<>();
            ProcessBuilder pb;
            if (useProot) {
                // Launch inside Debian 12 PRoot WITHOUT -0 so the Android kernel UID
                // (e.g. 10056) is preserved honestly for IsolationSelfTest.
                // Strip LD_LIBRARY_PATH & PROOT_* inside the guest via /usr/bin/env
                // so Debian glibc binaries never load Android Bionic .so files.
                cmd.add(prootPath);
                cmd.add("--link2symlink");
                cmd.add("-r");
                cmd.add(rootfs.getAbsolutePath());
                cmd.add("-b");
                cmd.add("/dev");
                cmd.add("-b");
                cmd.add("/proc");
                cmd.add("-b");
                cmd.add("/sys");
                cmd.add("-b");
                cmd.add(workspace.getAbsolutePath() + ":/workspace");
                cmd.add("-b");
                cmd.add(keyFile.getAbsolutePath() + ":/run/artex-exec.key");
                cmd.add("-b");
                cmd.add(nativeDir + ":/opt/artex-ro");
                cmd.add("-w");
                cmd.add("/workspace");
                cmd.add("/usr/bin/env");
                cmd.add("-u");
                cmd.add("LD_LIBRARY_PATH");
                cmd.add("-u");
                cmd.add("PROOT_LOADER");
                cmd.add("-u");
                cmd.add("PROOT_LOADER_32");
                cmd.add("-u");
                cmd.add("PROOT_TMP_DIR");
                cmd.add("PATH=/opt/jdk/bin:/opt/ghidra/support:/opt/jadx/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
                cmd.add("JAVA_HOME=/opt/jdk");
                cmd.add("JAVA_TOOL_OPTIONS=-XX:-UsePerfData");
                cmd.add("GHIDRA_INSTALL_DIR=/opt/ghidra");
                cmd.add("ANDROID_SDK_JAR=/opt/android-sdk/android.jar");
                cmd.add("NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates");
                cmd.add("DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true");
                cmd.add("HOME=/workspace/exec-home");
                cmd.add("TMPDIR=/tmp");
                cmd.add("/opt/artex-ro/libartex_executor.so");
                cmd.add("__artex-executor");
                cmd.add("-listen");
                cmd.add(listen);
                cmd.add("-key-file");
                cmd.add("/run/artex-exec.key");
                cmd.add("-data");
                cmd.add("/workspace");

                pb = new ProcessBuilder(cmd);
                pb.directory(workspace);
                pb.redirectErrorStream(true);
                Map<String, String> env = pb.environment();
                env.put("LD_LIBRARY_PATH", nativeDir);
                env.put("PROOT_LOADER", loaderPath);
                if (new File(loader32Path).exists()) {
                    env.put("PROOT_LOADER_32", loader32Path);
                }
                env.put("PROOT_TMP_DIR", tmpDir.getAbsolutePath());
                env.put("PROOT_NO_SECCOMP", "1");
            } else {
                cmd.add(binPath);
                cmd.add("__artex-executor");
                cmd.add("-listen");
                cmd.add(listen);
                cmd.add("-key-file");
                cmd.add(keyFile.getAbsolutePath());
                cmd.add("-data");
                cmd.add(workspace.getAbsolutePath());

                pb = new ProcessBuilder(cmd);
                pb.directory(workspace);
                pb.redirectErrorStream(true);
                Map<String, String> env = pb.environment();
                env.put("HOME", workspace.getAbsolutePath());
                env.put("TMPDIR", tmpDir.getAbsolutePath());
                env.put("PATH", "/system/bin:/system/xbin:" + nativeDir);
            }

            daemonProc = pb.start();
            running = true;
            String mode = useProot ? "proot-debian12" : "android-bare";
            lastStatus = "running:" + mode + ":" + listen + ":uid=" + android.os.Process.myUid();
            Log.i(TAG, "Started ARTEX executor daemon: " + lastStatus);

            final Process p = daemonProc;
            new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        Log.i(TAG, "[daemon] " + line);
                    }
                } catch (Exception e) {
                    Log.w(TAG, "Daemon log stream ended: " + e.getMessage());
                }
                try {
                    int code = p.waitFor();
                    Log.w(TAG, "Daemon exited with code " + code);
                    lastStatus = "exited:" + code;
                } catch (InterruptedException ignored) {
                }
                running = false;
            }, "artex-exec-log").start();
        } catch (Exception e) {
            running = false;
            lastStatus = "error:" + e.getMessage();
            Log.e(TAG, "Failed to start executor daemon", e);
        }
    }

    private synchronized void stopDaemon() {
        if (daemonProc != null) {
            try {
                daemonProc.destroyForcibly();
            } catch (Exception ignored) {
            }
            daemonProc = null;
        }
        running = false;
    }

    private void acquireWakeLock() {
        if (wakeLock == null) {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ArtexExecutor::DaemonLock");
                wakeLock.setReferenceCounted(false);
            }
        }
        if (wakeLock != null && !wakeLock.isHeld()) {
            wakeLock.acquire();
        }
    }

    @Override
    public void onDestroy() {
        stopDaemon();
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        super.onDestroy();
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String sha256File(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
        }
        return toHex(md.digest());
    }

    private static String readFileTrimmed(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[(int) f.length()];
            int off = 0, n;
            while (off < b.length && (n = in.read(b, off, b.length - off)) > 0) {
                off += n;
            }
            return new String(b, 0, off, StandardCharsets.UTF_8).trim();
        }
    }

    private void writePrivateFile(File file, String content) {
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
            fos.flush();
            file.setReadable(false, false);
            file.setWritable(false, false);
            file.setReadable(true, true);
            file.setWritable(true, true);
        } catch (Exception e) {
            Log.e(TAG, "Failed writing private file " + file, e);
        }
    }

    private void stageFileIntoWorkspace(String urlStr, String relPath) {
        try {
            URI uri = URI.create(urlStr);
            String host = uri.getHost();
            if (!"127.0.0.1".equals(host) && !"localhost".equals(host)) {
                Log.e(TAG, "Refused non-loopback STAGE_FILE URL: " + urlStr);
                return;
            }
            if (relPath.contains("..") || relPath.startsWith("/")) {
                Log.e(TAG, "Refused unsafe STAGE_FILE relPath: " + relPath);
                return;
            }
            File wsRoot = new File(getFilesDir(), "workspace").getCanonicalFile();
            wsRoot.mkdirs();
            File dst = new File(wsRoot, relPath).getCanonicalFile();
            if (!dst.getPath().startsWith(wsRoot.getPath() + File.separator)) {
                Log.e(TAG, "STAGE_FILE escaped workspace: " + dst);
                return;
            }
            File parent = dst.getParentFile();
            if (parent != null) parent.mkdirs();
            File tmp = new File(dst.getParentFile(), dst.getName() + ".part");
            HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(60000);
            long total = 0;
            try (InputStream in = conn.getInputStream();
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    total += n;
                }
            } finally {
                conn.disconnect();
            }
            if (dst.exists()) dst.delete();
            tmp.renameTo(dst);
            Log.i(TAG, "Staged workspace file " + relPath + " (" + total + " bytes)");
        } catch (Exception e) {
            Log.e(TAG, "STAGE_FILE failed for " + relPath, e);
        }
    }

    private void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        // Avoid traversing symlinks when deleting rootfs trees.
        try {
            if (!f.getAbsolutePath().equals(f.getCanonicalPath())) {
                f.delete();
                return;
            }
        } catch (Exception ignored) {
            f.delete();
            return;
        }
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) {
                deleteRecursive(c);
            }
        }
        f.delete();
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "ARTEX Isolated Executor", NotificationManager.IMPORTANCE_LOW);
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.createNotificationChannel(ch);
            }
        }
    }

    private Notification buildNotification(String text) {
        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return b.setContentTitle("ARTEX Isolated Executor")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true)
                .build();
    }
}
