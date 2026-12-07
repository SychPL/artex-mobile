package com.artex.app;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Build;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Policy-enforced Scoped Local ADB Bridge & Streamable HTTP MCP server hosted strictly
 * inside com.artex.app (Control Plane UID).
 *
 * Security invariants:
 * - libadb.so + ~/.android/adbkey stay sealed in com.artex.app private storage (mode 0700).
 * - com.artex.executor NEVER has adbkey or arbitrary adb shell access.
 * - Protected by a 256-bit Bearer token stored only in Control Plane PostgreSQL.
 * - Hard denylist unconditionally blocks ARTEX packages and core Android system packages.
 * - Uses Android NsdManager to auto-discover on-device Wireless Debugging ports (zero PC).
 */
public final class AdbBridgeServer {
    private static final String TAG = "ArtexAdbBridge";
    public static final int PORT = 8791;
    private static final String PREFS = "artex_adb_bridge";
    private static final String KEY_ENABLED = "enabled";
    private static final String KEY_LAST_PORT = "last_connect_port";

    private static final Pattern PKG_PATTERN = Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$");
    private static final Pattern ACT_PATTERN = Pattern.compile("^[a-zA-Z0-9_.$/-]+$");

    private final Context ctx;
    private final String bearerToken;
    private final File adbHome;
    private final File tmpDir;
    private final File stagingDir;
    private final String adbBin;
    private final SharedPreferences prefs;

    private ServerSocket serverSocket;
    private volatile boolean closed = false;
    private volatile int discoveredConnectPort = 0;
    private volatile int discoveredPairingPort = 0;
    private volatile String activeTarget = "";

    private NsdManager nsdManager;
    private NsdManager.DiscoveryListener connectDiscoveryListener;
    private NsdManager.DiscoveryListener pairingDiscoveryListener;

    // One-time tokens for staging pulled APKs into com.artex.executor/workspace
    private final ConcurrentHashMap<String, File> stagingTokens = new ConcurrentHashMap<>();

    public AdbBridgeServer(Context ctx, String bearerToken) {
        this.ctx = ctx.getApplicationContext();
        this.bearerToken = bearerToken;
        this.adbHome = new File(ctx.getFilesDir(), "cp/adb_home");
        this.tmpDir = new File(ctx.getFilesDir(), "tmp");
        this.stagingDir = new File(ctx.getCacheDir(), "adb_staging");
        this.adbBin = ctx.getApplicationInfo().nativeLibraryDir + "/libadb.so";
        this.prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);

        adbHome.mkdirs();
        adbHome.setReadable(false, false);
        adbHome.setWritable(false, false);
        adbHome.setExecutable(false, false);
        adbHome.setReadable(true, true);
        adbHome.setWritable(true, true);
        adbHome.setExecutable(true, true);
        tmpDir.mkdirs();
        stagingDir.mkdirs();
    }

    public boolean isBridgeEnabled() {
        return prefs.getBoolean(KEY_ENABLED, true);
    }

    public void setBridgeEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_ENABLED, enabled).apply();
    }

    public int getDiscoveredConnectPort() {
        return discoveredConnectPort > 0 ? discoveredConnectPort : prefs.getInt(KEY_LAST_PORT, 0);
    }

    public int getDiscoveredPairingPort() {
        return discoveredPairingPort;
    }

    public String getActiveTarget() {
        return activeTarget;
    }

    public void start() throws Exception {
        if (serverSocket != null && !serverSocket.isClosed()) return;
        closed = false;
        serverSocket = new ServerSocket(PORT, 16, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(this::acceptLoop, "artex-adb-mcp");
        t.setDaemon(true);
        t.start();
        startNsdDiscovery();
        Log.i(TAG, "Scoped Local ADB MCP Bridge listening on http://127.0.0.1:" + PORT + "/mcp");
    }

    public void close() {
        closed = true;
        stopNsdDiscovery();
        if (serverSocket != null) {
            try { serverSocket.close(); } catch (Exception ignored) {}
        }
    }

    private void startNsdDiscovery() {
        try {
            nsdManager = (NsdManager) ctx.getSystemService(Context.NSD_SERVICE);
            if (nsdManager == null) return;
            connectDiscoveryListener = makeDiscoveryListener(true);
            pairingDiscoveryListener = makeDiscoveryListener(false);
            nsdManager.discoverServices("_adb-tls-connect._tcp.", NsdManager.PROTOCOL_DNS_SD, connectDiscoveryListener);
            nsdManager.discoverServices("_adb-tls-pairing._tcp.", NsdManager.PROTOCOL_DNS_SD, pairingDiscoveryListener);
        } catch (Exception e) {
            Log.w(TAG, "NSD wireless ADB discovery unavailable: " + e.getMessage());
        }
    }

    private void stopNsdDiscovery() {
        if (nsdManager == null) return;
        try { if (connectDiscoveryListener != null) nsdManager.stopServiceDiscovery(connectDiscoveryListener); } catch (Exception ignored) {}
        try { if (pairingDiscoveryListener != null) nsdManager.stopServiceDiscovery(pairingDiscoveryListener); } catch (Exception ignored) {}
    }

    private NsdManager.DiscoveryListener makeDiscoveryListener(final boolean isConnect) {
        return new NsdManager.DiscoveryListener() {
            @Override public void onDiscoveryStarted(String regType) {}
            @Override public void onServiceFound(NsdServiceInfo info) {
                try {
                    nsdManager.resolveService(info, new NsdManager.ResolveListener() {
                        @Override public void onResolveFailed(NsdServiceInfo si, int err) {}
                        @Override public void onServiceResolved(NsdServiceInfo si) {
                            int p = si.getPort();
                            if (p > 0) {
                                if (isConnect) {
                                    discoveredConnectPort = p;
                                    prefs.edit().putInt(KEY_LAST_PORT, p).apply();
                                    Log.i(TAG, "Auto-discovered local Wireless ADB connect port: " + p);
                                } else {
                                    discoveredPairingPort = p;
                                    Log.i(TAG, "Auto-discovered local Wireless ADB pairing port: " + p);
                                }
                            }
                        }
                    });
                } catch (Exception ignored) {}
            }
            @Override public void onServiceLost(NsdServiceInfo info) {}
            @Override public void onDiscoveryStopped(String serviceType) {}
            @Override public void onStartDiscoveryFailed(String serviceType, int errorCode) {}
            @Override public void onStopDiscoveryFailed(String serviceType, int errorCode) {}
        };
    }

    public String pairWireless(int port, String code) {
        if (port <= 0 || port > 65535) return "ERROR: Invalid pairing port";
        if (code == null || !code.trim().matches("^[0-9]{6}$")) return "ERROR: Pairing code must be 6 digits";
        AdbResult r = runAdb(20, "pair", "127.0.0.1:" + port, code.trim());
        return r.output();
    }

    public String connectWireless(int port) {
        if (port <= 0 || port > 65535) return "ERROR: Invalid connect port";
        String target = "127.0.0.1:" + port;
        AdbResult r = runAdb(15, "connect", target);
        if (r.exitCode == 0 && r.out.toLowerCase(Locale.ROOT).contains("connected")) {
            activeTarget = target;
            prefs.edit().putInt(KEY_LAST_PORT, port).apply();
        }
        return r.output();
    }

    private String ensureConnectedTarget() throws Exception {
        if (!isBridgeEnabled()) {
            throw new IllegalStateException("Local ADB Bridge is disabled in ARTEX Engine settings.");
        }
        if (!new File(adbBin).exists()) {
            throw new IllegalStateException("Embedded libadb.so missing in nativeLibraryDir.");
        }
        // Check already connected devices first
        AdbResult devs = runAdb(8, "devices");
        for (String line : devs.out.split("\n")) {
            line = line.trim();
            if (line.endsWith("\tdevice") || line.contains(" device")) {
                String serial = line.split("\\s+")[0];
                if (serial.startsWith("127.0.0.1:") || serial.startsWith("localhost:")) {
                    activeTarget = serial;
                    return serial;
                }
            }
        }
        // Auto-connect to NSD-discovered or last-known Wireless Debugging port
        int port = getDiscoveredConnectPort();
        if (port > 0) {
            String target = "127.0.0.1:" + port;
            AdbResult c = runAdb(10, "connect", target);
            if (c.exitCode == 0 && c.out.toLowerCase(Locale.ROOT).contains("connected")) {
                activeTarget = target;
                return target;
            }
        }
        throw new IllegalStateException(
                "No paired local Wireless ADB session connected. Open ARTEX -> Engine -> Local ADB, " +
                "enable Developer Options -> Wireless Debugging, pair once with 6-digit code, and connect.");
    }

    public String getStatusSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("bridge_enabled=").append(isBridgeEnabled()).append("\n");
        sb.append("adb_binary=").append(new File(adbBin).exists() ? "ready" : "missing").append("\n");
        sb.append("discovered_connect_port=").append(discoveredConnectPort).append("\n");
        sb.append("discovered_pairing_port=").append(discoveredPairingPort).append("\n");
        sb.append("last_connect_port=").append(prefs.getInt(KEY_LAST_PORT, 0)).append("\n");
        try {
            String t = ensureConnectedTarget();
            AdbResult model = runAdb(5, "-s", t, "shell", "getprop", "ro.product.model");
            AdbResult rel = runAdb(5, "-s", t, "shell", "getprop", "ro.build.version.release");
            sb.append("connected=true\n");
            sb.append("target=").append(t).append("\n");
            sb.append("device=").append(model.out.trim()).append(" (Android ").append(rel.out.trim()).append(")\n");
        } catch (Exception e) {
            sb.append("connected=false\n");
            sb.append("note=").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    private static boolean isBlockedPackage(String pkg) {
        if (pkg == null) return true;
        String p = pkg.trim().toLowerCase(Locale.ROOT);
        if (!PKG_PATTERN.matcher(p).matches()) return true;
        if (p.equals("com.artex.app") || p.equals("com.artex.executor") || p.startsWith("com.artex.")) return true;
        if (p.equals("android") || p.equals("com.android.systemui") || p.equals("com.android.settings")
                || p.equals("com.android.phone") || p.equals("com.android.shell")
                || p.equals("com.google.android.gms") || p.equals("com.android.vending")
                || p.startsWith("com.android.providers.")) {
            return true;
        }
        return false;
    }

    private void acceptLoop() {
        while (!closed) {
            try {
                final Socket s = serverSocket.accept();
                Thread worker = new Thread(() -> handleClient(s), "artex-adb-req");
                worker.setDaemon(true);
                worker.start();
            } catch (Exception e) {
                if (!closed) Log.w(TAG, "Accept error: " + e.getMessage());
            }
        }
    }

    private void handleClient(Socket s) {
        try (Socket sock = s) {
            sock.setSoTimeout(120000);
            BufferedInputStream in = new BufferedInputStream(sock.getInputStream());
            OutputStream out = sock.getOutputStream();

            String reqLine = readLineAscii(in);
            if (reqLine == null || reqLine.isEmpty()) return;
            String[] parts = reqLine.split(" ");
            if (parts.length < 2) return;
            String method = parts[0];
            String path = parts[1];

            Map<String, String> headers = new HashMap<>();
            String h;
            while ((h = readLineAscii(in)) != null && !h.isEmpty()) {
                int colon = h.indexOf(':');
                if (colon > 0) {
                    headers.put(h.substring(0, colon).trim().toLowerCase(Locale.ROOT),
                            h.substring(colon + 1).trim());
                }
            }

            // Internal one-time file staging endpoint for adb_pull_apk -> com.artex.executor
            if ("GET".equals(method) && path.startsWith("/staging/")) {
                String tok = path.substring("/staging/".length());
                File f = stagingTokens.remove(tok);
                if (f == null || !f.isFile()) {
                    writeHttp(out, 404, "text/plain", "Not Found".getBytes(StandardCharsets.UTF_8));
                    return;
                }
                String hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
                        + f.length() + "\r\nConnection: close\r\n\r\n";
                out.write(hdr.getBytes(StandardCharsets.US_ASCII));
                try (FileInputStream fis = new FileInputStream(f)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = fis.read(buf)) > 0) out.write(buf, 0, n);
                }
                out.flush();
                return;
            }

            // All MCP calls require Bearer token authentication
            String auth = headers.get("authorization");
            if (!constantTimeEquals("Bearer " + bearerToken, auth)) {
                writeHttp(out, 401, "application/json", "{\"error\":\"unauthorized\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }

            if (!"POST".equals(method) || !"/mcp".equals(path)) {
                writeHttp(out, 404, "application/json", "{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }

            int contentLen = 0;
            String cl = headers.get("content-length");
            if (cl != null) contentLen = Integer.parseInt(cl);
            if (contentLen <= 0 || contentLen > 2 * 1024 * 1024) {
                writeHttp(out, 400, "application/json", "{\"error\":\"invalid_body\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            byte[] body = new byte[contentLen];
            int off = 0;
            while (off < contentLen) {
                int n = in.read(body, off, contentLen - off);
                if (n < 0) break;
                off += n;
            }

            JSONObject req = new JSONObject(new String(body, 0, off, StandardCharsets.UTF_8));
            String rpcMethod = req.optString("method", "");
            boolean hasId = req.has("id") && !req.isNull("id");
            Object id = hasId ? req.get("id") : null;

            if (rpcMethod.startsWith("notifications/") || !hasId) {
                writeHttp(out, 202, "application/json", new byte[0]);
                return;
            }

            JSONObject resp = new JSONObject();
            resp.put("jsonrpc", "2.0");
            resp.put("id", id);

            try {
                if ("initialize".equals(rpcMethod)) {
                    JSONObject result = new JSONObject();
                    result.put("protocolVersion", "2025-11-25");
                    JSONObject caps = new JSONObject();
                    caps.put("tools", new JSONObject());
                    result.put("capabilities", caps);
                    JSONObject info = new JSONObject();
                    info.put("name", "android-adb");
                    info.put("version", "1.0.0");
                    result.put("serverInfo", info);
                    resp.put("result", result);
                } else if ("ping".equals(rpcMethod)) {
                    resp.put("result", new JSONObject());
                } else if ("tools/list".equals(rpcMethod)) {
                    JSONObject result = new JSONObject();
                    result.put("tools", buildToolDefinitions());
                    resp.put("result", result);
                } else if ("tools/call".equals(rpcMethod)) {
                    JSONObject params = req.optJSONObject("params");
                    String toolName = params != null ? params.optString("name", "") : "";
                    JSONObject args = params != null ? params.optJSONObject("arguments") : null;
                    if (args == null) args = new JSONObject();
                    resp.put("result", executeTool(toolName, args));
                } else {
                    JSONObject err = new JSONObject();
                    err.put("code", -32601);
                    err.put("message", "Method not found: " + rpcMethod);
                    resp.put("error", err);
                }
            } catch (Exception e) {
                JSONObject err = new JSONObject();
                err.put("code", -32000);
                err.put("message", e.getMessage() != null ? e.getMessage() : e.toString());
                resp.put("error", err);
            }

            writeHttp(out, 200, "application/json", resp.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            Log.w(TAG, "Client handling error: " + e.getMessage());
        }
    }

    private JSONArray buildToolDefinitions() throws Exception {
        JSONArray tools = new JSONArray();
        tools.put(toolDef("adb_status",
                "Check local on-device Wireless ADB connection status, device model, and auto-discovered Wireless Debugging ports.",
                new JSONObject(), new String[0]));

        JSONObject listProps = new JSONObject();
        listProps.put("filter", prop("string", "Optional substring filter for package names."));
        listProps.put("include_system", prop("boolean", "Include system packages (default false, third-party only)."));
        tools.put(toolDef("adb_list_packages",
                "List installed Android packages on this phone to identify authorized target APKs.",
                listProps, new String[0]));

        JSONObject pkgOnly = new JSONObject();
        pkgOnly.put("package_name", prop("string", "Target Android package name (e.g. com.example.app)."));
        tools.put(toolDef("adb_dumpsys_package",
                "Inspect exported activities, services, receivers, content providers, permissions, and flags of a target Android package.",
                pkgOnly, new String[]{"package_name"}));

        tools.put(toolDef("adb_pull_apk",
                "Pull an installed target app's APK(s) from this phone directly into /workspace/apks/<package_name>/ inside the isolated Executor so REA, JADX, Ghidra, and apktool can analyze or modify it.",
                pkgOnly, new String[]{"package_name"}));

        JSONObject installProps = new JSONObject();
        installProps.put("workspace_apk_path", prop("string", "Path inside Executor workspace (e.g. apks/patched.apk or /workspace/apks/patched.apk)."));
        tools.put(toolDef("adb_install_apk",
                "Install a locally built or patched APK from Executor /workspace onto this phone via scoped ADB (refuses ARTEX and core system packages).",
                installProps, new String[]{"workspace_apk_path"}));

        JSONObject launchProps = new JSONObject();
        launchProps.put("package_name", prop("string", "Target Android package name."));
        launchProps.put("activity", prop("string", "Optional activity class name to launch directly (e.g. .MainActivity)."));
        tools.put(toolDef("adb_launch_app",
                "Launch a target Android app on this phone for live dynamic testing.",
                launchProps, new String[]{"package_name"}));

        tools.put(toolDef("adb_stop_app",
                "Force-stop a target Android app on this phone.",
                pkgOnly, new String[]{"package_name"}));

        JSONObject logProps = new JSONObject();
        logProps.put("package_name", prop("string", "Target Android package name whose PID logs to capture."));
        logProps.put("lines", prop("integer", "Maximum number of recent log lines (default 150, max 500)."));
        tools.put(toolDef("adb_logcat",
                "Capture recent logcat output filtered strictly to the target package's running PID.",
                logProps, new String[]{"package_name"}));

        return tools;
    }

    private JSONObject executeTool(String name, JSONObject args) throws Exception {
        try {
            String text;
            switch (name) {
                case "adb_status":
                    text = getStatusSummary();
                    break;
                case "adb_list_packages":
                    text = toolListPackages(args.optString("filter", ""), args.optBoolean("include_system", false));
                    break;
                case "adb_dumpsys_package":
                    text = toolDumpsysPackage(args.optString("package_name", ""));
                    break;
                case "adb_pull_apk":
                    text = toolPullApk(args.optString("package_name", ""));
                    break;
                case "adb_install_apk":
                    text = toolInstallApk(args.optString("workspace_apk_path", ""));
                    break;
                case "adb_launch_app":
                    text = toolLaunchApp(args.optString("package_name", ""), args.optString("activity", ""));
                    break;
                case "adb_stop_app":
                    text = toolStopApp(args.optString("package_name", ""));
                    break;
                case "adb_logcat":
                    text = toolLogcat(args.optString("package_name", ""), args.optInt("lines", 150));
                    break;
                default:
                    return mcpTextResult("Unknown tool: " + name, true);
            }
            return mcpTextResult(text, false);
        } catch (Exception e) {
            return mcpTextResult("ERROR: " + e.getMessage(), true);
        }
    }

    private String toolListPackages(String filter, boolean includeSystem) throws Exception {
        String target = ensureConnectedTarget();
        AdbResult r = includeSystem
                ? runAdb(15, "-s", target, "shell", "pm", "list", "packages")
                : runAdb(15, "-s", target, "shell", "pm", "list", "packages", "-3");
        String f = filter == null ? "" : filter.trim().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (String line : r.out.split("\n")) {
            line = line.trim();
            if (!line.startsWith("package:")) continue;
            String pkg = line.substring("package:".length()).trim();
            if (isBlockedPackage(pkg)) continue;
            if (!f.isEmpty() && !pkg.toLowerCase(Locale.ROOT).contains(f)) continue;
            sb.append(pkg).append("\n");
            count++;
        }
        return "Found " + count + " packages (filtered):\n" + sb;
    }

    private String toolDumpsysPackage(String pkg) throws Exception {
        if (isBlockedPackage(pkg)) throw new SecurityException("Package blocked by Control Plane denylist: " + pkg);
        String target = ensureConnectedTarget();
        AdbResult r = runAdb(15, "-s", target, "shell", "dumpsys", "package", pkg);
        String out = r.out;
        if (out.length() > 32000) {
            out = out.substring(0, 32000) + "\n... [truncated to 32 KB]";
        }
        return out;
    }

    private String toolPullApk(String pkg) throws Exception {
        if (isBlockedPackage(pkg)) throw new SecurityException("Package blocked by Control Plane denylist: " + pkg);
        String target = ensureConnectedTarget();
        AdbResult pathsRes = runAdb(15, "-s", target, "shell", "pm", "path", pkg);
        List<String> apkPaths = new ArrayList<>();
        for (String line : pathsRes.out.split("\n")) {
            line = line.trim();
            if (line.startsWith("package:")) {
                apkPaths.add(line.substring("package:".length()).trim());
            }
        }
        if (apkPaths.isEmpty()) {
            throw new IllegalArgumentException("Package not found on device: " + pkg);
        }

        File pkgStageDir = new File(stagingDir, pkg);
        pkgStageDir.mkdirs();
        StringBuilder sb = new StringBuilder();
        sb.append("Pulled ").append(pkg).append(" (").append(apkPaths.size()).append(" APK file(s)) into Executor workspace:\n");

        for (String remoteApk : apkPaths) {
            String baseName = new File(remoteApk).getName();
            if (!baseName.endsWith(".apk")) baseName = "base.apk";
            File localFile = new File(pkgStageDir, baseName);
            AdbResult pullRes = runAdb(60, "-s", target, "pull", remoteApk, localFile.getAbsolutePath());
            if (pullRes.exitCode != 0 || !localFile.isFile()) {
                throw new RuntimeException("adb pull failed for " + remoteApk + ": " + pullRes.output());
            }
            String sha = sha256File(localFile);
            String tok = randomHex(16);
            stagingTokens.put(tok, localFile);
            String relPath = "apks/" + pkg + "/" + baseName;
            sendStageFileIntent("http://127.0.0.1:" + PORT + "/staging/" + tok, relPath);

            // Wait up to 15s for ExecutorService to consume the one-time staging token
            long dl = System.currentTimeMillis() + 15000;
            while (stagingTokens.containsKey(tok) && System.currentTimeMillis() < dl) {
                Thread.sleep(150);
            }
            stagingTokens.remove(tok);
            sb.append(" - /workspace/").append(relPath)
                    .append(" (").append(localFile.length()).append(" bytes, sha256=").append(sha).append(")\n");
        }
        sb.append("Ready for analysis/modification with REA, jadx, ghidra (analyzeHeadless), and apktool.");
        return sb.toString();
    }

    private String toolInstallApk(String workspacePath) throws Exception {
        String target = ensureConnectedTarget();
        if (workspacePath == null || workspacePath.trim().isEmpty()) {
            throw new IllegalArgumentException("workspace_apk_path is required");
        }
        String rel = workspacePath.trim();
        if (rel.startsWith("/workspace/")) rel = rel.substring("/workspace/".length());
        while (rel.startsWith("/")) rel = rel.substring(1);
        if (rel.contains("..") || !rel.endsWith(".apk")) {
            throw new SecurityException("Path must be a .apk inside /workspace/: " + workspacePath);
        }

        File localApk = new File(stagingDir, "install_" + System.currentTimeMillis() + ".apk");
        Uri uri = Uri.parse("content://com.artex.executor.workspace/" + rel);
        try (InputStream in = ctx.getContentResolver().openInputStream(uri);
             FileOutputStream out = new FileOutputStream(localApk)) {
            if (in == null) throw new IllegalArgumentException("Could not open workspace APK: " + rel);
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }

        // Security check: inspect APK manifest BEFORE installing via ADB
        PackageManager pm = ctx.getPackageManager();
        PackageInfo info = pm.getPackageArchiveInfo(localApk.getAbsolutePath(), 0);
        if (info == null || info.packageName == null) {
            localApk.delete();
            throw new IllegalArgumentException("Invalid or corrupt APK archive: " + rel);
        }
        if (isBlockedPackage(info.packageName)) {
            localApk.delete();
            throw new SecurityException("Refused to install blocked package: " + info.packageName);
        }

        try {
            AdbResult res = runAdb(60, "-s", target, "install", "-r", "-t", localApk.getAbsolutePath());
            return "APK package=" + info.packageName + " (" + localApk.length() + " bytes)\n" + res.output();
        } finally {
            localApk.delete();
        }
    }

    private String toolLaunchApp(String pkg, String activity) throws Exception {
        if (isBlockedPackage(pkg)) throw new SecurityException("Package blocked by Control Plane denylist: " + pkg);
        String target = ensureConnectedTarget();
        AdbResult r;
        if (activity != null && !activity.trim().isEmpty()) {
            String act = activity.trim();
            if (!ACT_PATTERN.matcher(act).matches()) {
                throw new IllegalArgumentException("Invalid activity name: " + act);
            }
            r = runAdb(15, "-s", target, "shell", "am", "start", "-n", pkg + "/" + act);
        } else {
            r = runAdb(15, "-s", target, "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1");
        }
        return r.output();
    }

    private String toolStopApp(String pkg) throws Exception {
        if (isBlockedPackage(pkg)) throw new SecurityException("Package blocked by Control Plane denylist: " + pkg);
        String target = ensureConnectedTarget();
        AdbResult r = runAdb(10, "-s", target, "shell", "am", "force-stop", pkg);
        return "Stopped " + pkg + "\n" + r.output();
    }

    private String toolLogcat(String pkg, int lines) throws Exception {
        if (isBlockedPackage(pkg)) throw new SecurityException("Package blocked by Control Plane denylist: " + pkg);
        int limit = Math.max(10, Math.min(500, lines));
        String target = ensureConnectedTarget();
        AdbResult pidRes = runAdb(8, "-s", target, "shell", "pidof", "-s", pkg);
        String pid = pidRes.out.trim();
        if (!pid.matches("^[0-9]+$")) {
            return "Package " + pkg + " is not currently running (no PID). Launch it first with adb_launch_app.";
        }
        AdbResult r = runAdb(15, "-s", target, "shell", "logcat", "-d", "--pid=" + pid, "-t", String.valueOf(limit));
        return "logcat for " + pkg + " (pid=" + pid + "):\n" + r.output();
    }

    private void sendStageFileIntent(String url, String relPath) {
        Intent i = new Intent("com.artex.executor.STAGE_FILE");
        i.setComponent(new ComponentName("com.artex.executor", "com.artex.executor.ExecutorService"));
        i.putExtra("url", url);
        i.putExtra("rel_path", relPath);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(i);
        } else {
            ctx.startService(i);
        }
    }

    private AdbResult runAdb(int timeoutSec, String... args) {
        List<String> cmd = new ArrayList<>();
        cmd.add(adbBin);
        cmd.addAll(Arrays.asList(args));
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.directory(adbHome);
            Map<String, String> env = pb.environment();
            env.put("HOME", adbHome.getAbsolutePath());
            env.put("TMPDIR", tmpDir.getAbsolutePath());
            env.put("ADB_MDNS_OPENSCREEN", "0");
            pb.redirectErrorStream(true);
            p = pb.start();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            final Process proc = p;
            Thread reader = new Thread(() -> {
                try (InputStream is = proc.getInputStream()) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = is.read(buf)) > 0) {
                        if (baos.size() < 256 * 1024) baos.write(buf, 0, n);
                    }
                } catch (Exception ignored) {}
            });
            reader.start();
            boolean finished = p.waitFor(timeoutSec, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                return new AdbResult(124, baos.toString("UTF-8") + "\n[adb timed out]");
            }
            reader.join(2000);
            return new AdbResult(p.exitValue(), baos.toString("UTF-8"));
        } catch (Exception e) {
            if (p != null) p.destroyForcibly();
            return new AdbResult(1, "adb exec error: " + e.getMessage());
        }
    }

    private static final class AdbResult {
        final int exitCode;
        final String out;
        AdbResult(int exitCode, String out) {
            this.exitCode = exitCode;
            this.out = out != null ? out : "";
        }
        String output() {
            return (exitCode == 0 ? "" : "[exit=" + exitCode + "] ") + out.trim();
        }
    }

    private static JSONObject toolDef(String name, String desc, JSONObject props, String[] required) throws Exception {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        schema.put("properties", props);
        if (required.length > 0) {
            JSONArray req = new JSONArray();
            for (String r : required) req.put(r);
            schema.put("required", req);
        }
        JSONObject t = new JSONObject();
        t.put("name", name);
        t.put("description", desc);
        t.put("inputSchema", schema);
        return t;
    }

    private static JSONObject prop(String type, String desc) throws Exception {
        JSONObject p = new JSONObject();
        p.put("type", type);
        p.put("description", desc);
        return p;
    }

    private static JSONObject mcpTextResult(String text, boolean isError) throws Exception {
        JSONArray content = new JSONArray();
        JSONObject item = new JSONObject();
        item.put("type", "text");
        item.put("text", text);
        content.put(item);
        JSONObject res = new JSONObject();
        res.put("content", content);
        if (isError) res.put("isError", true);
        return res;
    }

    private static String readLineAscii(BufferedInputStream in) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') baos.write(b);
            if (baos.size() > 16384) break;
        }
        if (b == -1 && baos.size() == 0) return null;
        return baos.toString("US-ASCII");
    }

    private static void writeHttp(OutputStream out, int status, String contentType, byte[] body) throws Exception {
        String reason = status == 200 ? "OK" : status == 202 ? "Accepted" : status == 401 ? "Unauthorized" : status == 404 ? "Not Found" : "Bad Request";
        String hdr = "HTTP/1.1 " + status + " " + reason + "\r\n" +
                "Content-Type: " + contentType + "\r\n" +
                "Content-Length: " + body.length + "\r\n" +
                "Connection: close\r\n\r\n";
        out.write(hdr.getBytes(StandardCharsets.US_ASCII));
        if (body.length > 0) out.write(body);
        out.flush();
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        byte[] ba = a.getBytes(StandardCharsets.UTF_8);
        byte[] bb = b.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(ba, bb);
    }

    private static String sha256File(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        }
        byte[] d = md.digest();
        StringBuilder sb = new StringBuilder(64);
        for (byte b : d) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private static String randomHex(int numBytes) {
        byte[] b = new byte[numBytes];
        new SecureRandom().nextBytes(b);
        StringBuilder sb = new StringBuilder(numBytes * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
}
