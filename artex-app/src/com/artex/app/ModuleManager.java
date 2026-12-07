package com.artex.app;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * On-demand GitHub Releases Module Manager for ARTEX Mobile.
 *
 * Security model (Dual-UID preserved):
 * 1. Fetches modules.json from the configured GitHub repo (default: sychpl/artex-mobile).
 * 2. Downloads the selected module .tar.gz into com.artex.app cache AND verifies SHA-256.
 * 3. Streams the verified archive over a one-time 127.0.0.1 HTTP server with a 128-bit token
 *    to com.artex.executor (ACTION_INSTALL_MODULE, signature-protected CONTROL_EXECUTOR).
 * 4. com.artex.executor re-verifies SHA-256, caches the module (survives rootfs reset),
 *    and extracts it into its Debian 12 rootfs (/opt/...).
 */
public final class ModuleManager {
    private static final String TAG = "ArtexModules";
    private static final String PREFS = "artex_modules";
    private static final String KEY_MANIFEST_URL = "manifest_url";
    public static final String DEFAULT_MANIFEST_URL =
            "https://raw.githubusercontent.com/sychpl/artex-mobile/main/modules.json";

    public static final class ModuleInfo {
        public final String id;
        public final String name;
        public final String description;
        public final String version;
        public final long sizeBytes;
        public final String sha256;
        public final String url;
        public final List<String> requires;

        public ModuleInfo(String id, String name, String desc, String version,
                          long sizeBytes, String sha256, String url, List<String> requires) {
            this.id = id;
            this.name = name;
            this.description = desc;
            this.version = version;
            this.sizeBytes = sizeBytes;
            this.sha256 = sha256;
            this.url = url;
            this.requires = requires;
        }
    }

    public interface ProgressCallback {
        void onProgress(String msg);
    }

    private final Context ctx;
    private final SharedPreferences prefs;

    public ModuleManager(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        this.prefs = this.ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public String getManifestUrl() {
        return prefs.getString(KEY_MANIFEST_URL, DEFAULT_MANIFEST_URL);
    }

    public void setManifestUrl(String url) {
        if (url == null || url.trim().isEmpty()) {
            prefs.edit().remove(KEY_MANIFEST_URL).apply();
        } else {
            prefs.edit().putString(KEY_MANIFEST_URL, url.trim()).apply();
        }
    }

    public boolean isModuleInstalled(String modId) {
        try {
            Uri uri = Uri.parse("content://com.artex.executor.workspace/.artex-modules/" + modId + ".installed");
            try (InputStream in = ctx.getContentResolver().openInputStream(uri)) {
                return in != null;
            }
        } catch (Exception e) {
            return false;
        }
    }

    public List<ModuleInfo> fetchCatalog() throws Exception {
        String urlStr = getManifestUrl();
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(20000);
        conn.setRequestProperty("User-Agent", "ARTEX-Mobile/1.4");
        int code = conn.getResponseCode();
        if (code != 200) {
            throw new RuntimeException("HTTP " + code + " pobierając manifest z " + urlStr);
        }
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append("\n");
        } finally {
            conn.disconnect();
        }
        return parseCatalog(sb.toString());
    }

    private static List<ModuleInfo> parseCatalog(String jsonStr) throws Exception {
        JSONObject root = new JSONObject(jsonStr);
        JSONArray arr = root.getJSONArray("modules");
        List<ModuleInfo> list = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            List<String> reqs = new ArrayList<>();
            JSONArray rArr = o.optJSONArray("requires");
            if (rArr != null) {
                for (int j = 0; j < rArr.length(); j++) reqs.add(rArr.getString(j));
            }
            list.add(new ModuleInfo(
                    o.getString("id"),
                    o.getString("name"),
                    o.optString("description", ""),
                    o.optString("version", "1.0"),
                    o.optLong("size_bytes", 0),
                    o.getString("sha256").trim().toLowerCase(Locale.ROOT),
                    o.getString("url").trim(),
                    reqs
            ));
        }
        return list;
    }

    public void installModule(ModuleInfo mod, ProgressCallback cb) throws Exception {
        if (mod.sha256.length() != 64) {
            throw new IllegalArgumentException("Brak poprawnego SHA-256 w manifeście dla " + mod.id);
        }
        for (String dep : mod.requires) {
            if (!isModuleInstalled(dep)) {
                throw new IllegalStateException("Najpierw zainstaluj wymagany moduł: " + dep);
            }
        }
        File cacheDir = new File(ctx.getCacheDir(), "modules");
        cacheDir.mkdirs();
        File tmpFile = new File(cacheDir, mod.id + ".tar.gz.part");
        File archive = new File(cacheDir, mod.id + ".tar.gz");

        cb.onProgress("Pobieranie " + mod.id + " (" + formatMb(mod.sizeBytes) + ")...");
        HttpURLConnection conn = (HttpURLConnection) new URL(mod.url).openConnection();
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(120000);
        conn.setInstanceFollowRedirects(true);
        conn.setRequestProperty("User-Agent", "ARTEX-Mobile/1.4");
        int code = conn.getResponseCode();
        if (code != 200) {
            throw new RuntimeException("HTTP " + code + " pobierając " + mod.url);
        }

        long expectedLen = conn.getContentLengthLong();
        if (expectedLen <= 0) expectedLen = mod.sizeBytes;

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        long downloaded = 0;
        long lastReport = 0;
        try (InputStream in = conn.getInputStream();
             FileOutputStream out = new FileOutputStream(tmpFile)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
                out.write(buf, 0, n);
                downloaded += n;
                long now = System.currentTimeMillis();
                if (now - lastReport > 500) {
                    lastReport = now;
                    if (expectedLen > 0) {
                        int pct = (int) Math.min(100, (downloaded * 100L) / expectedLen);
                        cb.onProgress("Pobieranie " + mod.id + ": " + pct + "% (" + formatMb(downloaded) + " / " + formatMb(expectedLen) + ")");
                    } else {
                        cb.onProgress("Pobieranie " + mod.id + ": " + formatMb(downloaded));
                    }
                }
            }
        } finally {
            conn.disconnect();
        }

        String gotSha = toHex(md.digest());
        if (!mod.sha256.equals(gotSha)) {
            tmpFile.delete();
            throw new SecurityException("Niezgodny SHA-256 dla " + mod.id + "! Oczekiwano " + mod.sha256 + ", otrzymano " + gotSha);
        }
        if (archive.exists()) archive.delete();
        tmpFile.renameTo(archive);

        cb.onProgress("SHA-256 OK! Instalacja " + mod.id + " w izolowanym Executorze...");
        streamArchiveToExecutor(mod.id, archive, mod.sha256, cb);
        archive.delete();
        cb.onProgress("Moduł " + mod.id + " zainstalowany!");
    }

    public void installFromLocalUri(String modId, Uri uri, ProgressCallback cb) throws Exception {
        File cacheDir = new File(ctx.getCacheDir(), "modules");
        cacheDir.mkdirs();
        File archive = new File(cacheDir, modId + ".tar.gz");
        cb.onProgress("Kopiowanie i liczenie SHA-256 dla " + modId + "...");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = ctx.getContentResolver().openInputStream(uri);
             FileOutputStream out = new FileOutputStream(archive)) {
            if (in == null) throw new RuntimeException("Nie można odczytać wybranego pliku");
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
                out.write(buf, 0, n);
            }
        }
        String sha = toHex(md.digest());
        cb.onProgress("Instalacja lokalnego modułu " + modId + " w Executorze...");
        streamArchiveToExecutor(modId, archive, sha, cb);
        archive.delete();
        cb.onProgress("Moduł " + modId + " zainstalowany z pliku!");
    }

    public void removeModule(String modId) {
        Intent i = new Intent("com.artex.executor.REMOVE_MODULE");
        i.setComponent(new ComponentName("com.artex.executor", "com.artex.executor.ExecutorService"));
        i.putExtra("module_id", modId);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(i);
        } else {
            ctx.startService(i);
        }
    }

    private void streamArchiveToExecutor(String modId, File archive, String sha256, ProgressCallback cb) throws Exception {
        String token = randomHex(16);
        final boolean[] served = new boolean[]{false};
        ServerSocket ss = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"));
        int port = ss.getLocalPort();
        Thread t = new Thread(() -> {
            try (ServerSocket server = ss; Socket s = server.accept()) {
                s.setSoTimeout(60000);
                BufferedReader br = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
                String req = br.readLine();
                OutputStream out = s.getOutputStream();
                if (req == null || !req.startsWith("GET /mod?t=" + token + " HTTP/")) {
                    out.write("HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    return;
                }
                String hdr = "HTTP/1.0 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: "
                        + archive.length() + "\r\nConnection: close\r\n\r\n";
                out.write(hdr.getBytes(StandardCharsets.US_ASCII));
                try (FileInputStream fis = new FileInputStream(archive)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = fis.read(buf)) > 0) out.write(buf, 0, n);
                }
                out.flush();
                served[0] = true;
            } catch (Exception e) {
                Log.w(TAG, "One-time module stream ended: " + e.getMessage());
            }
        }, "artex-mod-stream");
        t.setDaemon(true);
        t.start();

        Intent i = new Intent("com.artex.executor.INSTALL_MODULE");
        i.setComponent(new ComponentName("com.artex.executor", "com.artex.executor.ExecutorService"));
        i.putExtra("module_id", modId);
        i.putExtra("url", "http://127.0.0.1:" + port + "/mod?t=" + token);
        i.putExtra("sha256", sha256);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(i);
        } else {
            ctx.startService(i);
        }

        // Wait up to 90s for Executor to download, verify SHA-256, and extract module marker
        long deadline = System.currentTimeMillis() + 90000;
        while (System.currentTimeMillis() < deadline) {
            if (served[0] && isModuleInstalled(modId)) return;
            Thread.sleep(500);
        }
        try { ss.close(); } catch (Exception ignored) {}
        if (!isModuleInstalled(modId)) {
            throw new RuntimeException("Executor nie potwierdził instalacji modułu " + modId + " w 90 s (sprawdź logi)");
        }
    }

    public static String formatMb(long bytes) {
        if (bytes <= 0) return "? MB";
        return String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0));
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private static String randomHex(int numBytes) {
        byte[] b = new byte[numBytes];
        new SecureRandom().nextBytes(b);
        return toHex(b);
    }
}
