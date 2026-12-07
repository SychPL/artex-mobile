package com.artex.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Process;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

public class MainActivity extends Activity {
    private static final int FILE_CHOOSER_RC = 4201;
    private static final String EXECUTOR_PKG = "com.artex.executor";
    private static final long MIN_EXECUTOR_VERSION_CODE = 6L;
    private static final String BUNDLED_EXECUTOR_ASSET = "artex-executor-arm64.apk";

    private WebView webView;
    private LinearLayout splashLayout;
    private LinearLayout installerLayout;
    private TextView installerStatus;
    private Button installExecutorBtn;
    private TextView splashStatus;
    private TextView topStatusPill;
    private TextView copyTokenBtn;
    private boolean loadedUrl = false;
    private boolean serviceStarted = false;
    private ValueCallback<Uri[]> filePathCallback;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable pollRunnable = new Runnable() {
        @Override
        public void run() {
            updateUI();
            handler.postDelayed(this, 600);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            getWindow().setStatusBarColor(Color.parseColor("#09090b"));
            getWindow().setNavigationBarColor(Color.parseColor("#09090b"));
        }

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#09090b"));

        // Main vertical container: slim native control bar + WebView
        LinearLayout mainCol = new LinearLayout(this);
        mainCol.setOrientation(LinearLayout.VERTICAL);
        mainCol.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // Handle Android 15/17 (targetSdk=35) mandatory edge-to-edge system bar & IME insets
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets sys = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                mainCol.setPadding(sys.left, sys.top, sys.right, sys.bottom);
            } else {
                mainCol.setPadding(
                        insets.getSystemWindowInsetLeft(),
                        insets.getSystemWindowInsetTop(),
                        insets.getSystemWindowInsetRight(),
                        insets.getSystemWindowInsetBottom());
            }
            return insets;
        });

        // Slim dark native Android control bar (1 compact row, never wraps vertically!)
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(Color.parseColor("#111114"));
        bar.setPadding(dp(12), dp(8), dp(10), dp(8));

        topStatusPill = new TextView(this);
        topStatusPill.setText("ARTEX · Booting...");
        topStatusPill.setTextColor(Color.parseColor("#a1a1aa"));
        topStatusPill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        topStatusPill.setSingleLine(true);
        topStatusPill.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        pillLp.setMarginEnd(dp(8));
        topStatusPill.setLayoutParams(pillLp);
        topStatusPill.setOnClickListener(v -> showControlDialog());
        bar.addView(topStatusPill);

        copyTokenBtn = makeChipButton("Token", "#14532d", "#4ade80");
        copyTokenBtn.setVisibility(View.GONE);
        copyTokenBtn.setOnClickListener(v -> {
            String tok = ControlPlaneService.setupToken;
            if (!tok.isEmpty()) {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("ARTEX Setup Token", tok));
                    Toast.makeText(this, "Setup token skopiowany", Toast.LENGTH_SHORT).show();
                }
            }
        });
        bar.addView(copyTokenBtn);

        TextView modsBtn = makeChipButton("Moduły", "#1f1f24", "#e4e4e7");
        modsBtn.setOnClickListener(v -> showModulesDialog());
        bar.addView(modsBtn);

        TextView adbBtn = makeChipButton("ADB", "#1f1f24", "#e4e4e7");
        adbBtn.setOnClickListener(v -> showLocalAdbDialog());
        bar.addView(adbBtn);

        TextView menuBtn = makeChipButton("Engine", "#1f1f24", "#e4e4e7");
        menuBtn.setOnClickListener(v -> showControlDialog());
        bar.addView(menuBtn);

        mainCol.addView(bar);

        // Subtle 1dp divider between native bar and WebView
        View divider = new View(this);
        divider.setBackgroundColor(Color.parseColor("#27272a"));
        divider.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
        mainCol.addView(divider);

        // Fullscreen WebView hosting mobile ARTEX UI
        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#09090b"));
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setUseWideViewPort(true);
        ws.setLoadWithOverviewMode(true);
        ws.setBuiltInZoomControls(true);
        ws.setDisplayZoomControls(false);
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(true);
        webView.setWebViewClient(new WebViewClient());
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> cb, FileChooserParams params) {
                if (filePathCallback != null) filePathCallback.onReceiveValue(null);
                filePathCallback = cb;
                try {
                    startActivityForResult(params.createIntent(), FILE_CHOOSER_RC);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
            }
        });
        LinearLayout.LayoutParams wvLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        webView.setLayoutParams(wvLp);
        mainCol.addView(webView);
        root.addView(mainCol);

        // Boot splash overlay
        splashLayout = new LinearLayout(this);
        splashLayout.setOrientation(LinearLayout.VERTICAL);
        splashLayout.setGravity(Gravity.CENTER);
        splashLayout.setBackgroundColor(Color.parseColor("#09090b"));
        splashLayout.setPadding(64, 64, 64, 64);

        TextView logo = new TextView(this);
        logo.setText("ARTEX");
        logo.setTextColor(Color.parseColor("#fafafa"));
        logo.setTextSize(34f);
        logo.setGravity(Gravity.CENTER);
        splashLayout.addView(logo);

        TextView sub = new TextView(this);
        sub.setText("Dual-UID Isolated Mobile Engine");
        sub.setTextColor(Color.parseColor("#71717a"));
        sub.setTextSize(14f);
        sub.setPadding(0, 8, 0, 48);
        sub.setGravity(Gravity.CENTER);
        splashLayout.addView(sub);

        splashStatus = new TextView(this);
        splashStatus.setText("Initializing...");
        splashStatus.setTextColor(Color.parseColor("#22c55e"));
        splashStatus.setTextSize(13f);
        splashStatus.setGravity(Gravity.CENTER);
        splashLayout.addView(splashStatus);

        Button logsBtn = new Button(this);
        logsBtn.setText("Engine Logs / Controls");
        logsBtn.setOnClickListener(v -> showControlDialog());
        LinearLayout.LayoutParams lbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lbLp.topMargin = 48;
        logsBtn.setLayoutParams(lbLp);
        splashLayout.addView(logsBtn);

        root.addView(splashLayout);

        // Zero-ADB 1-tap Executor self-installer overlay (shown only until com.artex.executor is installed)
        installerLayout = new LinearLayout(this);
        installerLayout.setOrientation(LinearLayout.VERTICAL);
        installerLayout.setGravity(Gravity.CENTER);
        installerLayout.setBackgroundColor(Color.parseColor("#09090b"));
        installerLayout.setPadding(72, 72, 72, 72);
        installerLayout.setVisibility(View.GONE);

        TextView instLogo = new TextView(this);
        instLogo.setText("ARTEX");
        instLogo.setTextColor(Color.parseColor("#fafafa"));
        instLogo.setTextSize(34f);
        instLogo.setGravity(Gravity.CENTER);
        installerLayout.addView(instLogo);

        TextView instTitle = new TextView(this);
        instTitle.setText("Krok 1/1 · Silnik izolacji (Dual-UID)");
        instTitle.setTextColor(Color.parseColor("#4ade80"));
        instTitle.setTextSize(16f);
        instTitle.setPadding(0, 14, 0, 28);
        instTitle.setGravity(Gravity.CENTER);
        installerLayout.addView(instTitle);

        TextView instDesc = new TextView(this);
        instDesc.setText(
                "Android wymaga osobnego pakietu wykonawczego, aby jądro Linuxa rozdzieliło uprawnienia " +
                "panelu ARTEX oraz bazy PostgreSQL od narzędzi pentestowych (nmap, nuclei, httpx, sqlmap).\n\n" +
                "Pakiet jest wbudowany w tę aplikację (offline, bez ADB i bez Termuxa). " +
                "Po zainstalowaniu nie pojawi się osobna ikona na pulpicie — wszystkim steruje ARTEX."
        );
        instDesc.setTextColor(Color.parseColor("#a1a1aa"));
        instDesc.setTextSize(13f);
        instDesc.setGravity(Gravity.CENTER);
        instDesc.setPadding(0, 0, 0, 36);
        installerLayout.addView(instDesc);

        installExecutorBtn = new Button(this);
        installExecutorBtn.setText("Zainstaluj silnik izolacji");
        installExecutorBtn.setAllCaps(false);
        installExecutorBtn.setTextSize(15f);
        installExecutorBtn.setPadding(48, 28, 48, 28);
        installExecutorBtn.setOnClickListener(v -> triggerExecutorInstall());
        installerLayout.addView(installExecutorBtn);

        installerStatus = new TextView(this);
        installerStatus.setText("Gotowy do instalacji offline");
        installerStatus.setTextColor(Color.parseColor("#71717a"));
        installerStatus.setTextSize(12f);
        installerStatus.setPadding(0, 28, 0, 0);
        installerStatus.setGravity(Gravity.CENTER);
        installerLayout.addView(installerStatus);

        root.addView(installerLayout);
        setContentView(root);
        if (Build.VERSION.SDK_INT >= 30) {
            root.post(() -> {
                WindowInsetsController ctrl = getWindow().getInsetsController();
                if (ctrl != null) {
                    ctrl.setSystemBarsAppearance(0,
                            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS |
                            WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
                }
            });
        }

        checkExecutorAndBoot();
    }

    private boolean isExecutorReady() {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(EXECUTOR_PKG, 0);
            long vc = Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
            return vc >= MIN_EXECUTOR_VERSION_CODE;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    private void checkExecutorAndBoot() {
        if (!isExecutorReady()) {
            installerLayout.setVisibility(View.VISIBLE);
            splashLayout.setVisibility(View.GONE);
            try {
                getPackageManager().getPackageInfo(EXECUTOR_PKG, 0);
                installExecutorBtn.setText("Zaktualizuj silnik izolacji");
                installerStatus.setText("Wykryto starszą wersję silnika — wymagana szybka aktualizacja");
            } catch (PackageManager.NameNotFoundException e) {
                installExecutorBtn.setText("Zainstaluj silnik izolacji");
                installerStatus.setText("Po kliknięciu potwierdź okno systemowe Androida");
            }
            return;
        }

        installerLayout.setVisibility(View.GONE);
        if (!ControlPlaneService.healthy) {
            splashLayout.setVisibility(View.VISIBLE);
        }
        if (!serviceStarted) {
            serviceStarted = true;
            Intent svc = new Intent(this, ControlPlaneService.class);
            svc.setAction(ControlPlaneService.ACTION_START);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        }
    }

    private void triggerExecutorInstall() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !getPackageManager().canRequestPackageInstalls()) {
            installerStatus.setText("Włącz 'Zezwalaj z tego źródła' dla ARTEX, a potem wróć i kliknij ponownie.");
            Toast.makeText(this, "Włącz 'Zezwalaj z tego źródła' dla ARTEX", Toast.LENGTH_LONG).show();
            Intent settings = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + getPackageName()));
            startActivity(settings);
            return;
        }

        installExecutorBtn.setEnabled(false);
        installerStatus.setText("Przygotowywanie pakietu silnika izolacji...");
        new Thread(() -> {
            try {
                File outApk = new File(getCacheDir(), ApkContentProvider.EXECUTOR_CACHE_FILE);
                try (InputStream in = getAssets().open(BUNDLED_EXECUTOR_ASSET);
                     FileOutputStream out = new FileOutputStream(outApk)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                    }
                }
                Uri contentUri = Uri.parse("content://" + ApkContentProvider.AUTHORITY + ApkContentProvider.EXECUTOR_PATH);
                Intent install = new Intent(Intent.ACTION_VIEW);
                install.setDataAndType(contentUri, ApkContentProvider.APK_MIME);
                install.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                install.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                runOnUiThread(() -> {
                    installExecutorBtn.setEnabled(true);
                    installerStatus.setText("Potwierdź instalację w oknie systemowym Androida...");
                    startActivity(install);
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    installExecutorBtn.setEnabled(true);
                    installerStatus.setText("Błąd przygotowania instalatora: " + e.getMessage());
                });
            }
        }, "artex-stage-apk").start();
    }

    private void updateUI() {
        if (!isExecutorReady()) {
            installerLayout.setVisibility(View.VISIBLE);
            return;
        }
        installerLayout.setVisibility(View.GONE);
        splashStatus.setText(ControlPlaneService.stageText);
        if (ControlPlaneService.healthy) {
            topStatusPill.setText("● Isolated · Dual-UID");
            topStatusPill.setTextColor(Color.parseColor("#4ade80"));
            splashLayout.setVisibility(View.GONE);
            if (!loadedUrl) {
                loadedUrl = true;
                webView.loadUrl("http://127.0.0.1:8787/");
            }
        } else {
            topStatusPill.setText("◌ " + ControlPlaneService.stageText);
            topStatusPill.setTextColor(ControlPlaneService.state.startsWith("error")
                    ? Color.parseColor("#f87171")
                    : Color.parseColor("#facc15"));
        }
        copyTokenBtn.setVisibility(ControlPlaneService.setupToken.isEmpty() ? View.GONE : View.VISIBLE);
    }

    private void showControlDialog() {
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        boolean batteryUnrestricted = Build.VERSION.SDK_INT < 23
                || (pm != null && pm.isIgnoringBatteryOptimizations(getPackageName()));

        ScrollView sv = new ScrollView(this);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(36, 24, 36, 24);

        StringBuilder sb = new StringBuilder();
        sb.append("Control Plane UID: ").append(Process.myUid()).append("\n");
        sb.append("State: ").append(ControlPlaneService.state).append("\n");
        sb.append("Isolation: ").append(ControlPlaneService.isolationSummary).append("\n");
        sb.append("PostgreSQL: Embedded PG 18.7 (Unix Socket Only, W^X)\n");
        sb.append("Bateria w tle (ARTEX): ").append(batteryUnrestricted ? "Bez ograniczeń ✓" : "Zoptymalizowana (ustaw 'Bez ograniczeń'!)").append("\n\n");
        sb.append("--- Startup Logs ---\n");
        for (String line : ControlPlaneService.getRecentLogs()) {
            sb.append(line).append("\n");
        }
        TextView tv = new TextView(this);
        tv.setText(sb.toString());
        tv.setTextSize(11f);
        col.addView(tv);

        LinearLayout actRow = new LinearLayout(this);
        actRow.setOrientation(LinearLayout.HORIZONTAL);
        actRow.setPadding(0, 16, 0, 0);

        Button batBtn = new Button(this);
        batBtn.setAllCaps(false);
        batBtn.setText(batteryUnrestricted ? "Bateria Executora" : "Bateria: Bez ograniczeń");
        batBtn.setOnClickListener(v -> {
            try {
                if (!batteryUnrestricted && Build.VERSION.SDK_INT >= 23) {
                    Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                            Uri.parse("package:" + getPackageName()));
                    startActivity(i);
                } else {
                    Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.parse("package:" + EXECUTOR_PKG));
                    startActivity(i);
                    Toast.makeText(this, "Ustaw Bateria -> Bez ograniczeń także dla ARTEX Executor", Toast.LENGTH_LONG).show();
                }
            } catch (Exception e) {
                Toast.makeText(this, "Otwórz Ustawienia -> Aplikacje -> ARTEX -> Bateria -> Bez ograniczeń", Toast.LENGTH_LONG).show();
            }
        });
        actRow.addView(batBtn);

        Button stopBtn = new Button(this);
        stopBtn.setAllCaps(false);
        stopBtn.setText("Zatrzymaj silnik");
        stopBtn.setOnClickListener(v -> {
            serviceStarted = false;
            loadedUrl = false;
            Intent i = new Intent(this, ControlPlaneService.class);
            i.setAction(ControlPlaneService.ACTION_STOP);
            startService(i);
            Toast.makeText(this, "Zatrzymano silnik ARTEX", Toast.LENGTH_SHORT).show();
            finish();
        });
        actRow.addView(stopBtn);
        col.addView(actRow);
        sv.addView(col);

        new AlertDialog.Builder(this)
                .setTitle("ARTEX Mobile Engine")
                .setView(sv)
                .setPositiveButton("Reload UI", (d, w) -> {
                    if (ControlPlaneService.healthy) webView.reload();
                })
                .setNeutralButton("Reset Rootfs", (d, w) -> {
                    Intent i = new Intent(this, ControlPlaneService.class);
                    i.setAction(ControlPlaneService.ACTION_RESET_EXECUTOR_ROOTFS);
                    startService(i);
                    Toast.makeText(this, "Resetting Debian 12 rootfs (moduły zostaną zachowane)...", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Restart Stack", (d, w) -> {
                    loadedUrl = false;
                    splashLayout.setVisibility(View.VISIBLE);
                    Intent i = new Intent(this, ControlPlaneService.class);
                    i.setAction(ControlPlaneService.ACTION_RESTART);
                    startService(i);
                })
                .show();
    }

    private void showLocalAdbDialog() {
        AdbBridgeServer bridge = ControlPlaneService.adbBridge;
        if (bridge == null) {
            Toast.makeText(this, "ARTEX jeszcze startuje — poczekaj chwilę", Toast.LENGTH_SHORT).show();
            return;
        }
        ScrollView sv = new ScrollView(this);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(40, 24, 40, 24);

        TextView help = new TextView(this);
        help.setText(
                "Lokalny most ADB (Scoped MCP) pozwala agentom ARTEX pobierać APK celu do REA/Ghidry/apktool, " +
                "instalować zmodyfikowane lub lokalnie skompilowane APK oraz czytać logcat celu — bez komputera.\n\n" +
                "Klucze ADB zostają w Control Plane (UID ARTEX); pakiety ARTEX i systemowe są trwale zablokowane.\n\n" +
                "Parowanie jednorazowe: otwórz Opcje programisty -> Debugowanie bezprzewodowe (najwygodniej na podzielonym ekranie), " +
                "kliknij 'Sparuj urządzenie za pomocą kodu parowania' i wpisz port + 6-cyfrowy kod poniżej."
        );
        help.setTextSize(12f);
        col.addView(help);

        CheckBox enableCb = new CheckBox(this);
        enableCb.setText("Włącz narzędzia android-adb dla agentów ARTEX");
        enableCb.setChecked(bridge.isBridgeEnabled());
        enableCb.setOnCheckedChangeListener((b, checked) -> bridge.setBridgeEnabled(checked));
        col.addView(enableCb);

        TextView statusTv = new TextView(this);
        statusTv.setText("Sprawdzanie statusu ADB...");
        statusTv.setTextSize(11f);
        statusTv.setPadding(0, 16, 0, 16);
        col.addView(statusTv);

        EditText pairPortEt = new EditText(this);
        pairPortEt.setHint("Port parowania (np. 37845)");
        if (bridge.getDiscoveredPairingPort() > 0) {
            pairPortEt.setText(String.valueOf(bridge.getDiscoveredPairingPort()));
        }
        col.addView(pairPortEt);

        EditText pairCodeEt = new EditText(this);
        pairCodeEt.setHint("6-cyfrowy kod parowania");
        col.addView(pairCodeEt);

        EditText connPortEt = new EditText(this);
        connPortEt.setHint("Port połączenia (auto-wykrywany z Wireless Debugging)");
        if (bridge.getDiscoveredConnectPort() > 0) {
            connPortEt.setText(String.valueOf(bridge.getDiscoveredConnectPort()));
        }
        col.addView(connPortEt);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button pairBtn = new Button(this);
        pairBtn.setText("Sparuj");
        pairBtn.setOnClickListener(v -> {
            String ps = pairPortEt.getText().toString().trim();
            String code = pairCodeEt.getText().toString().trim();
            statusTv.setText("Parowanie z 127.0.0.1:" + ps + "...");
            new Thread(() -> {
                try {
                    String res = bridge.pairWireless(Integer.parseInt(ps), code);
                    runOnUiThread(() -> statusTv.setText("Wynik parowania:\n" + res));
                } catch (Exception e) {
                    runOnUiThread(() -> statusTv.setText("Błąd parowania: " + e.getMessage()));
                }
            }).start();
        });
        btnRow.addView(pairBtn);

        Button connBtn = new Button(this);
        connBtn.setText("Połącz");
        connBtn.setOnClickListener(v -> {
            String cs = connPortEt.getText().toString().trim();
            statusTv.setText("Łączenie z 127.0.0.1:" + cs + "...");
            new Thread(() -> {
                try {
                    String res = bridge.connectWireless(Integer.parseInt(cs));
                    runOnUiThread(() -> statusTv.setText("Wynik połączenia:\n" + res));
                } catch (Exception e) {
                    runOnUiThread(() -> statusTv.setText("Błąd połączenia: " + e.getMessage()));
                }
            }).start();
        });
        btnRow.addView(connBtn);

        Button devSettingsBtn = new Button(this);
        devSettingsBtn.setText("Opcje prog.");
        devSettingsBtn.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
            } catch (Exception e) {
                Toast.makeText(this, "Otwórz Ustawienia -> Opcje programisty -> Debugowanie bezprzewodowe", Toast.LENGTH_LONG).show();
            }
        });
        btnRow.addView(devSettingsBtn);
        col.addView(btnRow);

        sv.addView(col);

        new Thread(() -> {
            String st = bridge.getStatusSummary();
            runOnUiThread(() -> statusTv.setText(st));
        }).start();

        new AlertDialog.Builder(this)
                .setTitle("Local ADB Bridge (bez PC)")
                .setView(sv)
                .setPositiveButton("Zamknij", null)
                .show();
    }

    private void showModulesDialog() {
        ModuleManager mm = new ModuleManager(this);
        ScrollView sv = new ScrollView(this);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(36, 24, 36, 24);

        TextView intro = new TextView(this);
        intro.setText("Dodatkowe moduły pobierane na żądanie z GitHub Releases (weryfikowane SHA-256). " +
                "Zainstalowane moduły są zapisywane w cache Executora i przetrwają nawet reset rootfs.");
        intro.setTextSize(12f);
        col.addView(intro);

        EditText urlEt = new EditText(this);
        urlEt.setText(mm.getManifestUrl());
        urlEt.setTextSize(11f);
        col.addView(urlEt);

        TextView statusTv = new TextView(this);
        statusTv.setText("Ładowanie katalogu modułów...");
        statusTv.setTextSize(12f);
        statusTv.setPadding(0, 12, 0, 12);
        col.addView(statusTv);

        LinearLayout listCol = new LinearLayout(this);
        listCol.setOrientation(LinearLayout.VERTICAL);
        col.addView(listCol);

        Runnable loadCatalog = () -> {
            mm.setManifestUrl(urlEt.getText().toString().trim());
            statusTv.setText("Pobieranie " + mm.getManifestUrl() + "...");
            listCol.removeAllViews();
            new Thread(() -> {
                try {
                    java.util.List<ModuleManager.ModuleInfo> mods = mm.fetchCatalog();
                    runOnUiThread(() -> {
                        statusTv.setText("Znaleziono " + mods.size() + " modułów:");
                        for (ModuleManager.ModuleInfo m : mods) {
                            boolean installed = mm.isModuleInstalled(m.id);
                            LinearLayout card = new LinearLayout(this);
                            card.setOrientation(LinearLayout.VERTICAL);
                            card.setPadding(0, 16, 0, 16);

                            TextView title = new TextView(this);
                            title.setText((installed ? "● " : "○ ") + m.name + " [" + ModuleManager.formatMb(m.sizeBytes) + "]");
                            title.setTextSize(13f);
                            card.addView(title);

                            TextView desc = new TextView(this);
                            desc.setText(m.description + (installed ? "\nStatus: ZAINSTALOWANY" : "\nStatus: Do pobrania"));
                            desc.setTextSize(11f);
                            card.addView(desc);

                            Button actionBtn = new Button(this);
                            actionBtn.setAllCaps(false);
                            actionBtn.setText(installed ? "Usuń moduł" : "Pobierz i zainstaluj");
                            actionBtn.setOnClickListener(v -> {
                                actionBtn.setEnabled(false);
                                if (installed) {
                                    mm.removeModule(m.id);
                                    statusTv.setText("Usunięto moduł " + m.id);
                                    actionBtn.setText("Usunięto");
                                } else {
                                    new Thread(() -> {
                                        try {
                                            mm.installModule(m, msg -> runOnUiThread(() -> statusTv.setText(msg)));
                                            runOnUiThread(() -> {
                                                actionBtn.setText("Zainstalowano ✓");
                                                Toast.makeText(this, "Moduł " + m.id + " gotowy!", Toast.LENGTH_SHORT).show();
                                            });
                                        } catch (Exception e) {
                                            runOnUiThread(() -> {
                                                actionBtn.setEnabled(true);
                                                statusTv.setText("Błąd instalacji " + m.id + ": " + e.getMessage());
                                            });
                                        }
                                    }, "artex-mod-dl").start();
                                }
                            });
                            card.addView(actionBtn);
                            listCol.addView(card);
                        }
                    });
                } catch (Exception e) {
                    runOnUiThread(() -> statusTv.setText("Nie udało się pobrać katalogu: " + e.getMessage() +
                            "\n\nUpewnij się, że wrzuciłeś modules.json i paczki z out/modules/ do repo sychpl/artex-mobile (GitHub Releases)."));
                }
            }, "artex-mod-cat").start();
        };

        Button refreshBtn = new Button(this);
        refreshBtn.setAllCaps(false);
        refreshBtn.setText("Odśwież katalog z Gita");
        refreshBtn.setOnClickListener(v -> loadCatalog.run());
        col.addView(refreshBtn);

        sv.addView(col);
        loadCatalog.run();

        new AlertDialog.Builder(this)
                .setTitle("Moduły ARTEX (sychpl/artex-mobile)")
                .setView(sv)
                .setPositiveButton("Zamknij", null)
                .show();
    }

    @Override
    protected void onResume() {
        super.onResume();
        checkExecutorAndBoot();
        handler.post(pollRunnable);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(pollRunnable);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == FILE_CHOOSER_RC && filePathCallback != null) {
            Uri[] res = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
            filePathCallback.onReceiveValue(res);
            filePathCallback = null;
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    private TextView makeChipButton(String label, String bgHex, String fgHex) {
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextColor(Color.parseColor(fgHex));
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        tv.setSingleLine(true);
        tv.setGravity(Gravity.CENTER);
        tv.setPadding(dp(10), dp(6), dp(10), dp(6));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(bgHex));
        bg.setCornerRadius(dp(8));
        bg.setStroke(dp(1), Color.parseColor("#2e2e36"));
        tv.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMarginStart(dp(6));
        tv.setLayoutParams(lp);
        return tv;
    }
}
