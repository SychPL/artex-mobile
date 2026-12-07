# ARTEX Mobile (Android Dual-UID Isolated Pentest & RE Suite)

Pełny, lokalny port **ARTEX** na nierootowanego Androida (`targetSdk=35`, zweryfikowany na Samsung Galaxy S24 Ultra, Android 17 / API 37) bez Termuxa i bez ADB z komputera.

## Architektura bezpieczeństwa (Kernel Dual-UID)

- **`com.artex.app` (Control Plane, `targetSdk=35`, nie-debuggable):**
  - Natywny serwer ARTEX (`android/arm64` CGO/Bionic DNS + mobilny interfejs Next.js).
  - Wbudowany **PostgreSQL 18.7** uruchamiany bezpośrednio z read-only `nativeLibraryDir` (zgodny z W^X, naprawa `memfd_create` dla Androida 17 w `android-runtime/pg-memfd-shmem.c`), wyłącznie prywatny Unix socket (`0700`), `scram-sha-256`, brak portu TCP `5432`.
  - **Scoped Local ADB Bridge (`AdbBridgeServer.java`, `127.0.0.1:8791/mcp`):** natywne `adb 37.0.0` + klucze `~/.android/adbkey` izolowane wyłącznie w Control Plane; 8 narzędzi MCP z twardą denylistą chroniącą pakiety ARTEX i system Android.
  - **Menedżer modułów (`ModuleManager.java`):** pobiera opcjonalne pakiety z GitHub Releases na podstawie `modules.json` z podwójną weryfikacją SHA-256.
- **`com.artex.executor` (Izolowany Executor, osobny UID jądra, `targetSdk=35`, headless):**
  - Wbudowany w główny instalator APK (instalacja offline 1 kliknięciem przez systemowy PackageInstaller).
  - Chroniony uprawnieniem `signature`-level `com.artex.permission.CONTROL_EXECUTOR` + wzajemny handshake HMAC-SHA256.
  - Uruchamia rootfs Debiana 12 ARM64 w PRoot **bez `-0`** (prawdziwy UID Androida, przechodzi `IsolationSelfTest` bez żadnych flag bypass).

## Instalacja (1 plik, zero ADB)

1. Pobierz **`ARTEX-installer-arm64.apk`** z zakładki [Releases](https://github.com/sychpl/artex-mobile/releases).
2. Zainstaluj normalnie na telefonie i otwórz **ARTEX**.
3. Kliknij **„Zainstaluj silnik izolacji”** (wbudowany headless `com.artex.executor`).
4. Po starcie ustaw w Androidzie baterię na **„Bez ograniczeń”** (przycisk w menu **Engine**) dla pracy w tle.

## Moduły na żądanie (`modules.json`)

Bazowy instalator zawiera offline pełny pentest toolbox (`nmap`, `nuclei` + 13 899 szablonów, `httpx`, `subfinder`, `katana`, `ffuf`, `dalfox`, `sqlmap`, `impacket`, `hydra`, `john`, `binwalk`, `pwntools`, `Node 22` + **`rea@6.4.0` MCP** — 170 narzędzi).

Ciężkie moduły doinstalowujesz w aplikacji przyciskiem **Moduły** na górnym pasku:
- **`apk-studio` (~213 MB):** OpenJDK 25 ARM64 + JADX 1.5.7 + Apktool 3.0.3 + Android SDK 35/37 (`aapt2`, `d8`, `zipalign`, `apksigner`, `android.jar`, `artex-build-apk`) — lokalna dekompilacja, modyfikacja i kompilacja APK na telefonie.
- **`ghidra-arm64` (~475 MB):** Ghidra 12.1.4 Headless z natywnie skompilowanym dekompilatorem `linux_arm_64/decompile` (8/8 zielonych testów w `rea doctor`).

## Raport techniczny i benchmarki

Szczegółowe pomiary wydajności (Dual-UID vs QEMU TCG) oraz wyniki testów izolacji na S24 Ultra: [PROOT_STATUS.md](PROOT_STATUS.md).
