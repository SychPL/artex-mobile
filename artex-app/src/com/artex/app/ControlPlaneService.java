package com.artex.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.content.res.AssetFileDescriptor;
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
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public class ControlPlaneService extends Service {
    private static final String TAG = "ArtexControlPlane";
    private static final String CHANNEL_ID = "artex_cp_channel";
    private static final int NOTIF_ID = 8787;

    public static final String ACTION_START = "com.artex.app.START";
    public static final String ACTION_STOP = "com.artex.app.STOP";
    public static final String ACTION_RESTART = "com.artex.app.RESTART";
    public static final String ACTION_RESET_EXECUTOR_ROOTFS = "com.artex.app.RESET_EXECUTOR_ROOTFS";

    public static volatile String state = "stopped";
    public static volatile String stageText = "Starting ARTEX...";
    public static volatile String isolationSummary = "pending";
    public static volatile String setupToken = "";
    public static volatile boolean healthy = false;
    public static volatile AdbBridgeServer adbBridge = null;
    private static final List<String> recentLogs = Collections.synchronizedList(new ArrayList<>());

    private Process pgProc;
    private volatile boolean pgReady = false;
    private Process artexProc;
    private String adbBridgeToken = "";
    private PowerManager.WakeLock wakeLock;
    private volatile boolean booting = false;

    public static List<String> getRecentLogs() {
        synchronized (recentLogs) {
            return new ArrayList<>(recentLogs);
        }
    }

    private static void addLog(String line) {
        // Never leak the setup token into Android logcat; keep only sanitized text in logcat.
        if (line.contains("Setup token for the /setup page:")) {
            int idx = line.indexOf("Setup token for the /setup page:");
            String tok = line.substring(idx + "Setup token for the /setup page:".length()).trim();
            if (!tok.isEmpty()) {
                setupToken = tok;
            }
            Log.i(TAG, "[artex] Setup token captured securely in Control Plane RAM");
            synchronized (recentLogs) {
                recentLogs.add("[auth] Setup token ready (use Copy Setup Token button)");
                if (recentLogs.size() > 80) recentLogs.remove(0);
            }
            return;
        }
        Log.i(TAG, line);
        synchronized (recentLogs) {
            recentLogs.add(line);
            if (recentLogs.size() > 80) recentLogs.remove(0);
        }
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
            stopAll();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_RESET_EXECUTOR_ROOTFS.equals(action)) {
            sendExecutorIntent("com.artex.executor.RESET_ROOTFS", null, null, null);
            return START_STICKY;
        }

        startForegroundCompat(buildNotification("Booting isolated ARTEX stack..."));
        acquireWakeLock();

        if (ACTION_RESTART.equals(action)) {
            new Thread(() -> {
                stopAll();
                bootStack();
            }, "artex-restart").start();
        } else if (!healthy && !booting) {
            new Thread(this::bootStack, "artex-boot").start();
        }
        return START_STICKY;
    }

    private void startForegroundCompat(Notification notif) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, notif);
        }
    }

    private synchronized void bootStack() {
        if (booting) return;
        booting = true;
        healthy = false;
        state = "booting";
        isolationSummary = "checking...";
        RootfsAssetServer rootfsServer = null;
        try {
            File files = getFilesDir();
            File tmpDir = new File(files, "tmp");
            File cpDir = new File(files, "cp");
            File cpData = new File(cpDir, "data");
            File cpKeys = new File(cpDir, "keys");
            File cpSkills = new File(cpDir, "skills");
            tmpDir.mkdirs();
            cpData.mkdirs();
            cpKeys.mkdirs();
            cpSkills.mkdirs();
            setOwnerOnlyDir(cpKeys);

            // 1. Prepare & start embedded PostgreSQL 18.7 directly from read-only nativeLibraryDir (W^X / targetSdk=35)
            stageText = "1/4 Starting embedded PostgreSQL 18 (Unix socket)...";
            addLog(stageText);
            File pgRoot = new File(files, "pg");
            ensureAndStartPostgres(pgRoot, tmpDir, cpDir);

            // 2. Ensure 256-bit shared HMAC key & start headless com.artex.executor (signature-protected!)
            //    Also expose bundled Debian 12 pentest toolbox on an ephemeral loopback port for first-run provisioning.
            stageText = "2/4 Starting isolated Executor (distinct Android UID)...";
            addLog(stageText);
            File execKeyFile = new File(cpKeys, "exec.key");
            String execKey;
            if (!execKeyFile.exists()) {
                execKey = randomHex(32);
                writeOwnerOnlyFile(execKeyFile, execKey + "\n");
            } else {
                execKey = readTrimmed(execKeyFile);
            }

            String rootfsUrl = null;
            String rootfsSha256 = readAssetSha256("artex-debian-toolbox.sha256");
            if (rootfsSha256 != null) {
                rootfsServer = new RootfsAssetServer(this, "artex-debian-toolbox.tar.gz");
                rootfsUrl = rootfsServer.start();
                addLog("Offline Debian 12 toolbox server ready on loopback for first-run provisioning");
            }

            sendExecutorIntent("com.artex.executor.START", execKey, rootfsUrl, rootfsSha256);

            long execWaitStart = System.currentTimeMillis();
            boolean execUp = false;
            while (System.currentTimeMillis() - execWaitStart < 120000) {
                if (waitForTcp("127.0.0.1", 7461, 1500)) {
                    execUp = true;
                    break;
                }
                if (System.currentTimeMillis() - execWaitStart > 3500) {
                    stageText = "2/4 Extracting/updating offline Debian 12 toolbox (~15-35s)...";
                }
            }
            if (!execUp) {
                throw new RuntimeException("Isolated Executor (com.artex.executor) did not open 127.0.0.1:7461. Is com.artex.executor installed?");
            }
            addLog("Isolated Executor reachable on 127.0.0.1:7461");

            // 2.5 Start policy-enforced Scoped Local ADB MCP Bridge (127.0.0.1:8791) inside Control Plane UID
            File adbTokFile = new File(cpKeys, "adb_bridge.token");
            if (!adbTokFile.exists()) {
                adbBridgeToken = randomHex(32);
                writeOwnerOnlyFile(adbTokFile, adbBridgeToken + "\n");
            } else {
                adbBridgeToken = readTrimmed(adbTokFile);
            }
            if (adbBridge == null) {
                adbBridge = new AdbBridgeServer(this, adbBridgeToken);
                adbBridge.start();
                addLog("Scoped Local ADB MCP Bridge listening on http://127.0.0.1:" + AdbBridgeServer.PORT + "/mcp");
            }

            // 3. Start embedded ARTEX Control Plane binary
            stageText = "3/4 Running Dual-UID Isolation Self-Test & starting ARTEX...";
            addLog(stageText);
            startArtexServer(cpDir, cpData, cpKeys, cpSkills, execKeyFile, tmpDir);

            // 4. Wait for HTTP /api/health
            stageText = "4/4 Waiting for ARTEX API health...";
            if (!waitForHealth(25000)) {
                throw new RuntimeException("ARTEX Control Plane did not pass /api/health (check startup logs)");
            }
            healthy = true;
            state = "running";
            stageText = "Ready (" + isolationSummary + ")";
            addLog("ARTEX Control Plane healthy on http://127.0.0.1:8787 (UID " + android.os.Process.myUid() + ")");
            updateNotification("Running · " + isolationSummary);
        } catch (Exception e) {
            healthy = false;
            state = "error";
            stageText = "Error: " + e.getMessage();
            addLog("BOOT ERROR: " + e.getMessage());
            Log.e(TAG, "Stack boot failed", e);
            updateNotification("Boot error — open app for logs");
        } finally {
            if (rootfsServer != null) {
                rootfsServer.close();
            }
            booting = false;
        }
    }

    private File ensureAndStartPostgres(File pgRoot, File tmpDir, File cpDir) throws Exception {
        String nativeDir = getApplicationInfo().nativeLibraryDir;
        File pgBinLegacy = new File(pgRoot, "bin");
        if (pgBinLegacy.exists()) {
            // Remove any pre-targetSdk=35 copied binaries from filesDir (W^X clean)
            deleteRecursive(pgBinLegacy);
        }

        File pgLib = new File(pgRoot, "lib");
        File pgPkgLib = new File(pgLib, "postgresql");
        File pgShare = new File(pgRoot, "share");
        File pgShareDir = new File(pgShare, "postgresql");
        File pgEtc = new File(pgRoot, "etc");
        File pgData = new File(pgRoot, "data");
        File pgSock = new File(pgRoot, "sock");
        pgPkgLib.mkdirs();
        pgShare.mkdirs();
        pgEtc.mkdirs();
        pgSock.mkdirs();
        setOwnerOnlyDir(pgSock);

        // Extract share/postgresql once (tsearch, timezone, extensions metadata)
        if (!new File(pgShareDir, "postgres.bki").exists()) {
            File tmpShareTar = new File(tmpDir, "pg-share.tar.gz");
            try (InputStream in = getAssets().open("pg-share.tar.gz");
                 FileOutputStream out = new FileOutputStream(tmpShareTar)) {
                byte[] buf = new byte[32768];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            int rc = runCmd(new String[]{
                    "/system/bin/tar", "-xzf", tmpShareTar.getAbsolutePath(),
                    "-C", pgShare.getAbsolutePath(), "--no-same-owner"
            }, null, pgRoot);
            tmpShareTar.delete();
            if (rc != 0) throw new RuntimeException("Failed extracting pg-share.tar.gz rc=" + rc);
        }

        // Symlinks matched by patched PKGLIBDIR/SHAREDIR in libpostgres.so (W^X targetSdk=35)
        ensureSymlink(pgPkgLib.getAbsolutePath(), new File(pgRoot, "pkglib"));
        ensureSymlink(pgShareDir.getAbsolutePath(), new File(pgRoot, "sh"));

        // Symlinks in filesDir pointing to read-only nativeLibraryDir (.so inode is apk_data_file => W^X compliant)
        ensureSymlink(nativeDir + "/libcrypto.so", new File(pgLib, "libcrypto.so.3"));
        ensureSymlink(nativeDir + "/libssl.so", new File(pgLib, "libssl.so.3"));
        ensureSymlink(nativeDir + "/libicudata.so", new File(pgLib, "libicudata.so.79"));
        ensureSymlink(nativeDir + "/libicui18n.so", new File(pgLib, "libicui18n.so.79"));
        ensureSymlink(nativeDir + "/libicuuc.so", new File(pgLib, "libicuuc.so.79"));
        ensureSymlink(nativeDir + "/libncursesw.so", new File(pgLib, "libncursesw.so.6"));
        ensureSymlink(nativeDir + "/libreadline.so", new File(pgLib, "libreadline.so.8"));
        ensureSymlink(nativeDir + "/libxml2.so", new File(pgLib, "libxml2.so.16"));
        ensureSymlink(nativeDir + "/libz.so", new File(pgLib, "libz.so.1"));

        ensureSymlink(nativeDir + "/libpg_plpgsql.so", new File(pgPkgLib, "plpgsql.so"));
        ensureSymlink(nativeDir + "/libpg_pgcrypto.so", new File(pgPkgLib, "pgcrypto.so"));
        ensureSymlink(nativeDir + "/libpg_dict_snowball.so", new File(pgPkgLib, "dict_snowball.so"));

        String postgresExe = nativeDir + "/libpostgres.so";
        String psqlExe = nativeDir + "/libpsql.so";
        if (!new File(postgresExe).exists() || !new File(psqlExe).exists()) {
            throw new RuntimeException("Missing embedded PostgreSQL binaries in " + nativeDir);
        }

        Map<String, String> pgEnv = buildPgEnv(pgLib, nativeDir, tmpDir);

        // Extract pre-initialized empty PostgreSQL 18.7 cluster template once (zero initdb needed under W^X!)
        File pgVersion = new File(pgData, "PG_VERSION");
        File scramMarker = new File(pgData, ".needs_scram_bootstrap");
        if (!pgVersion.exists()) {
            deleteRecursive(pgData);
            pgData.mkdirs();
            File tmpTar = new File(tmpDir, "pg-template.tar.gz");
            try (InputStream in = getAssets().open("pg-template.tar.gz");
                 FileOutputStream out = new FileOutputStream(tmpTar)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            int rc = runCmd(new String[]{
                    "/system/bin/tar", "-xzf", tmpTar.getAbsolutePath(),
                    "-C", pgData.getAbsolutePath(), "--no-same-owner"
            }, null, pgRoot);
            tmpTar.delete();
            if (rc != 0 || !pgVersion.exists()) {
                throw new RuntimeException("Failed extracting pg-template.tar.gz rc=" + rc);
            }
            setOwnerOnlyDir(pgData);

            String conf = "\n# ARTEX Android embedded configuration\n" +
                    "listen_addresses = ''\n" +
                    "unix_socket_directories = '" + pgSock.getAbsolutePath() + "'\n" +
                    "unix_socket_permissions = 0700\n" +
                    "password_encryption = 'scram-sha-256'\n" +
                    "shared_memory_type = mmap\n" +
                    "dynamic_shared_memory_type = mmap\n" +
                    "dynamic_library_path = '" + pgPkgLib.getAbsolutePath() + ":$libdir'\n" +
                    "max_connections = 20\n" +
                    "timezone = 'UTC'\n" +
                    "log_timezone = 'UTC'\n";
            try (FileOutputStream fos = new FileOutputStream(new File(pgData, "postgresql.conf"), true)) {
                fos.write(conf.getBytes(StandardCharsets.UTF_8));
            }
            // Temporary local trust for postgres superuser ONLY during 1st-boot SCRAM provisioning
            // (socket dir is already 0700 owned exclusively by com.artex.app UID).
            writeOwnerOnlyFile(new File(pgData, "pg_hba.conf"), "local   all   postgres   trust\n");
            writeOwnerOnlyFile(scramMarker, "1\n");
            addLog("Extracted clean PostgreSQL 18.7 template cluster (W^X targetSdk=35)");
        } else {
            setOwnerOnlyDir(pgData);
        }

        // Start embedded postgres directly from read-only nativeLibraryDir (zero filesDir exec!)
        File sockFile = new File(pgSock, ".s.PGSQL.5432");
        if (pgProc == null || !pgProc.isAlive() || !sockFile.exists() || !pgReady) {
            stopPostgresOnly();
            pgReady = false;
            File pidFile = new File(pgData, "postmaster.pid");
            if (pidFile.exists()) pidFile.delete();

            ProcessBuilder pb = new ProcessBuilder(
                    postgresExe,
                    "-D", pgData.getAbsolutePath()
            );
            pb.directory(pgRoot);
            pb.environment().clear();
            pb.environment().putAll(pgEnv);
            pb.redirectErrorStream(true);
            pgProc = pb.start();
            final Process p = pgProc;
            new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        if (line.contains("database system is ready to accept connections")) {
                            pgReady = true;
                        }
                        addLog("[pg] " + line);
                    }
                } catch (Exception ignored) {
                }
            }, "artex-pg-log").start();

            long deadline = System.currentTimeMillis() + 15000;
            while (System.currentTimeMillis() < deadline) {
                if (pgReady && sockFile.exists()) break;
                if (!p.isAlive()) {
                    throw new RuntimeException("Embedded PostgreSQL exited early with rc=" + p.exitValue());
                }
                Thread.sleep(100);
            }
            if (!pgReady || !sockFile.exists()) {
                throw new RuntimeException("Embedded PostgreSQL did not reach ready state at " + sockFile);
            }
            addLog("Embedded PostgreSQL 18 ready on private Unix socket " + sockFile.getAbsolutePath());
        }

        // Provision random SCRAM-SHA-256 credentials + artex DB + lock down pg_hba.conf once
        File cfgFile = new File(cpDir, "config.json");
        File pgSuperPwFile = new File(cpDir, "keys/pg_super.pw");
        if (!cfgFile.exists() || scramMarker.exists()) {
            String superPw;
            if (pgSuperPwFile.exists()) {
                superPw = readTrimmed(pgSuperPwFile);
            } else {
                superPw = randomHex(20);
                writeOwnerOnlyFile(pgSuperPwFile, superPw + "\n");
            }
            String artexPw = randomHex(24);
            Map<String, String> psqlEnv = buildPgEnv(pgLib, nativeDir, tmpDir);
            if (!scramMarker.exists()) {
                psqlEnv.put("PGPASSWORD", superPw);
            }

            String sql = "SET password_encryption = 'scram-sha-256'; " +
                    "ALTER ROLE postgres WITH PASSWORD '" + superPw + "'; " +
                    "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'artex') THEN " +
                    "CREATE ROLE artex LOGIN PASSWORD '" + artexPw + "'; " +
                    "ELSE ALTER ROLE artex WITH PASSWORD '" + artexPw + "'; END IF; END $$;";
            int r1 = runCmd(new String[]{
                    psqlExe,
                    "-w", "-h", pgSock.getAbsolutePath(), "-U", "postgres", "-d", "postgres",
                    "-v", "ON_ERROR_STOP=1", "-c", sql
            }, psqlEnv, pgRoot);
            if (r1 != 0) throw new RuntimeException("Provision SCRAM roles failed rc=" + r1);

            // Create database artex (ignore error if already exists)
            runCmd(new String[]{
                    psqlExe,
                    "-w", "-h", pgSock.getAbsolutePath(), "-U", "postgres", "-d", "postgres",
                    "-c", "CREATE DATABASE artex OWNER artex;"
            }, psqlEnv, pgRoot);

            // Lock down pg_hba.conf to scram-sha-256 and reload PG config
            writeOwnerOnlyFile(new File(pgData, "pg_hba.conf"), "local   all   all   scram-sha-256\n");
            psqlEnv.put("PGPASSWORD", superPw);
            int rReload = runCmd(new String[]{
                    psqlExe,
                    "-w", "-h", pgSock.getAbsolutePath(), "-U", "postgres", "-d", "postgres",
                    "-v", "ON_ERROR_STOP=1", "-c", "SELECT pg_reload_conf();"
            }, psqlEnv, pgRoot);
            if (rReload != 0) throw new RuntimeException("pg_reload_conf failed rc=" + rReload);
            if (scramMarker.exists()) scramMarker.delete();

            String json = "{\n  \"database\": {\n    \"dsn\": \"postgres://artex:" + artexPw +
                    "@/artex?host=" + pgSock.getAbsolutePath() + "&sslmode=disable\"\n  }\n}\n";
            writeOwnerOnlyFile(cfgFile, json);
            addLog("Provisioned SCRAM-SHA-256 PostgreSQL roles, artex DB, and config.json (0600)");
        }
        return pgSock;
    }

    private void startArtexServer(File cpDir, File cpData, File cpKeys, File cpSkills, File execKeyFile, File tmpDir) throws Exception {
        stopArtexOnly();
        String binPath = getApplicationInfo().nativeLibraryDir + "/libartex_server.so";
        if (!new File(binPath).exists()) {
            throw new RuntimeException("Missing embedded ARTEX binary: " + binPath);
        }
        ProcessBuilder pb = new ProcessBuilder(
                binPath,
                "-addr", "127.0.0.1:8787",
                "-proxy", "127.0.0.1:8788",
                "-data", cpData.getAbsolutePath(),
                "-exec-remote", "127.0.0.1:7461",
                "-exec-remote-key-file", execKeyFile.getAbsolutePath()
        );
        pb.directory(cpDir);
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        env.put("ARTEX_JWT_KEY_DIR", cpKeys.getAbsolutePath());
        env.put("ARTEX_CONFIG", new File(cpDir, "config.json").getAbsolutePath());
        env.put("ARTEX_SKILL_DIR", cpSkills.getAbsolutePath());
        env.put("ARTEX_SEED_REA_MCP", "1");
        if (adbBridgeToken != null && !adbBridgeToken.isEmpty()) {
            env.put("ARTEX_ANDROID_ADB_TOKEN", adbBridgeToken);
        }
        env.put("HOME", cpDir.getAbsolutePath());
        env.put("TMPDIR", tmpDir.getAbsolutePath());
        env.put("PATH", "/system/bin:/system/xbin:" + getApplicationInfo().nativeLibraryDir);

        artexProc = pb.start();
        final Process p = artexProc;
        new Thread(() -> {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.contains("[isolation] remote executor verified:")) {
                        isolationSummary = line.substring(line.indexOf("server_uid="));
                    } else if (line.contains("[isolation] self-test passed")) {
                        if ("checking...".equals(isolationSummary)) isolationSummary = "isolated";
                    } else if (line.contains("enforce isolation failed")) {
                        isolationSummary = "FAILED";
                    }
                    addLog(line);
                }
            } catch (Exception ignored) {
            }
            try {
                int code = p.waitFor();
                addLog("ARTEX server exited with code " + code);
                if (artexProc == p) {
                    healthy = false;
                    state = "exited:" + code;
                }
            } catch (InterruptedException ignored) {
            }
        }, "artex-server-log").start();
    }

    private void sendExecutorIntent(String action, String keyHex, String rootfsUrl, String rootfsSha256) {
        Intent i = new Intent(action);
        i.setComponent(new ComponentName("com.artex.executor", "com.artex.executor.ExecutorService"));
        i.putExtra("listen", "127.0.0.1:7461");
        if (keyHex != null) {
            i.putExtra("key_hex", keyHex);
        }
        if (rootfsUrl != null && rootfsSha256 != null) {
            i.putExtra("rootfs_url", rootfsUrl);
            i.putExtra("rootfs_sha256", rootfsSha256);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(i);
        } else {
            startService(i);
        }
    }

    private String readAssetSha256(String assetName) {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(getAssets().open(assetName), StandardCharsets.UTF_8))) {
            String line = br.readLine();
            if (line == null) return null;
            String tok = line.trim().split("\\s+")[0];
            return tok.length() == 64 ? tok : null;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Ephemeral loopback-only HTTP server with a per-boot 128-bit token that streams
     * the bundled offline Debian 12 pentest toolbox asset directly to com.artex.executor.
     */
    private static final class RootfsAssetServer {
        private final Context ctx;
        private final String assetName;
        private final String token;
        private ServerSocket serverSocket;
        private volatile boolean closed = false;

        RootfsAssetServer(Context ctx, String assetName) {
            this.ctx = ctx;
            this.assetName = assetName;
            byte[] b = new byte[16];
            new SecureRandom().nextBytes(b);
            StringBuilder sb = new StringBuilder(32);
            for (byte x : b) sb.append(String.format("%02x", x & 0xff));
            this.token = sb.toString();
        }

        String start() throws Exception {
            serverSocket = new ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"));
            int port = serverSocket.getLocalPort();
            Thread t = new Thread(this::acceptLoop, "artex-rootfs-http");
            t.setDaemon(true);
            t.start();
            return "http://127.0.0.1:" + port + "/rootfs.tar.gz?t=" + token;
        }

        private void acceptLoop() {
            while (!closed) {
                try (Socket s = serverSocket.accept()) {
                    s.setSoTimeout(30000);
                    BufferedReader br = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
                    String req = br.readLine();
                    OutputStream out = s.getOutputStream();
                    String expected = "GET /rootfs.tar.gz?t=" + token + " HTTP/";
                    if (req == null || !req.startsWith(expected)) {
                        out.write("HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                        continue;
                    }
                    try (AssetFileDescriptor afd = ctx.getAssets().openFd(assetName);
                         InputStream in = afd.createInputStream()) {
                        long len = afd.getLength();
                        String hdr = "HTTP/1.0 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: " + len + "\r\nConnection: close\r\n\r\n";
                        out.write(hdr.getBytes(StandardCharsets.US_ASCII));
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in.read(buf)) > 0) {
                            out.write(buf, 0, n);
                        }
                        out.flush();
                    }
                } catch (Exception e) {
                    if (!closed) {
                        Log.w(TAG, "Rootfs loopback serve error: " + e.getMessage());
                    }
                }
            }
        }

        void close() {
            closed = true;
            if (serverSocket != null) {
                try { serverSocket.close(); } catch (Exception ignored) {}
            }
        }
    }

    private void stopArtexOnly() {
        if (artexProc != null) {
            try { artexProc.destroy(); } catch (Exception ignored) {}
            artexProc = null;
        }
        healthy = false;
    }

    private void stopPostgresOnly() {
        if (pgProc != null) {
            try {
                pgProc.destroy();
                pgProc.waitFor(3, java.util.concurrent.TimeUnit.SECONDS);
                if (pgProc.isAlive()) pgProc.destroyForcibly();
            } catch (Exception ignored) {
            }
            pgProc = null;
        }
    }

    private synchronized void stopAll() {
        stopArtexOnly();
        stopPostgresOnly();
        if (adbBridge != null) {
            adbBridge.close();
            adbBridge = null;
        }
        try {
            sendExecutorIntent("com.artex.executor.STOP", null, null, null);
        } catch (Exception ignored) {
        }
        state = "stopped";
    }

    private Map<String, String> buildPgEnv(File pgLib, String nativeDir, File tmpDir) {
        Map<String, String> env = new java.util.HashMap<>(System.getenv());
        env.put("PATH", "/system/bin:" + nativeDir);
        env.put("LD_LIBRARY_PATH", pgLib.getAbsolutePath() + ":" + nativeDir);
        env.put("TMPDIR", tmpDir.getAbsolutePath());
        env.put("HOME", getFilesDir().getAbsolutePath());
        return env;
    }

    private int runCmd(String[] argv, Map<String, String> env, File cwd) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(argv);
        if (cwd != null) pb.directory(cwd);
        if (env != null) {
            pb.environment().clear();
            pb.environment().putAll(env);
        }
        pb.redirectErrorStream(true);
        Process p = pb.start();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = br.readLine()) != null) {
                addLog("[pg] " + line);
            }
        }
        return p.waitFor();
    }

    private boolean waitForTcp(String host, int port, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(host, port), 500);
                return true;
            } catch (Exception ignored) {
            }
            try { Thread.sleep(250); } catch (InterruptedException e) { return false; }
        }
        return false;
    }

    private boolean waitForHealth(long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("http://127.0.0.1:8787/api/health").openConnection();
                c.setConnectTimeout(1000);
                c.setReadTimeout(1000);
                int code = c.getResponseCode();
                c.disconnect();
                if (code == 200) return true;
            } catch (Exception ignored) {
            }
            try { Thread.sleep(300); } catch (InterruptedException e) { return false; }
        }
        return false;
    }

    private void ensureSymlink(String target, File link) throws Exception {
        if (link.exists() || isSymlink(link)) {
            link.delete();
        }
        Os.symlink(target, link.getAbsolutePath());
    }

    private boolean isSymlink(File f) {
        try {
            Os.lstat(f.getAbsolutePath());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private void setOwnerOnlyDir(File d) {
        d.setReadable(false, false);
        d.setWritable(false, false);
        d.setExecutable(false, false);
        d.setReadable(true, true);
        d.setWritable(true, true);
        d.setExecutable(true, true);
    }

    private void writeOwnerOnlyFile(File f, String content) throws Exception {
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
            fos.flush();
        }
        f.setReadable(false, false);
        f.setWritable(false, false);
        f.setReadable(true, true);
        f.setWritable(true, true);
    }

    private String readTrimmed(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[(int) f.length()];
            int off = 0, n;
            while (off < b.length && (n = in.read(b, off, b.length - off)) > 0) off += n;
            return new String(b, 0, off, StandardCharsets.UTF_8).trim();
        }
    }

    private String randomHex(int numBytes) {
        byte[] b = new byte[numBytes];
        new SecureRandom().nextBytes(b);
        StringBuilder sb = new StringBuilder(numBytes * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    private void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        File[] ch = f.listFiles();
        if (ch != null) for (File c : ch) deleteRecursive(c);
        f.delete();
    }

    private void acquireWakeLock() {
        if (wakeLock == null) {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ArtexControlPlane::Lock");
                wakeLock.setReferenceCounted(false);
            }
        }
        if (wakeLock != null && !wakeLock.isHeld()) wakeLock.acquire();
    }

    @Override
    public void onDestroy() {
        stopAll();
        if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        super.onDestroy();
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "ARTEX Control Plane", NotificationManager.IMPORTANCE_LOW);
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, openIntent, PendingIntent.FLAG_IMMUTABLE);
        Intent stopIntent = new Intent(this, ControlPlaneService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stopIntent, PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return b.setContentTitle("ARTEX Local Pentest")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_menu_compass)
                .setContentIntent(pi)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Zatrzymaj", stopPi)
                .setOngoing(true)
                .build();
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
    }
}
