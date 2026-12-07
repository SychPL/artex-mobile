# ARTEX na S24 Ultra: stan wdrożenia izolacji (Dual-UID + QEMU)

Stan na 2026-12-07. Dokument zapisuje rzeczywiste pomiary i działające wdrożenie na Samsungu Galaxy S24 Ultra (`SM-S928B`, Android 17 / API 37, Snapdragon 8 Gen 3). Nie uruchamiano skanów wobec sieci klienta ani nie wprowadzano rzeczywistych kluczy LLM.

## Rozwiązanie docelowe: Zero-ADB Single-APK Offline Installer (`targetSdk=35`, Dual-UID) — ZWERYFIKOWANE NA S24 ULTRA

Cały stos działa obecnie bez Termuksa, bez roota i bez ADB (`--bypass-low-target-sdk-block` nie jest już potrzebne) z jednego pliku instalacyjnego **`out/ARTEX-installer-arm64.apk`** (`312 723 888 B`, SHA-256 `2AEC2523E1442DF4CA0CCB6B9B9FCA71BC42DF88502754CFC6D2FA9159E91CE6`):

1. **Control Plane + Instalator Offline (`com.artex.app`, `targetSdk=35`, nie-debuggable, UID `10306`):**
   - Natywna binarka `GOOS=android GOARCH=arm64 CGO_ENABLED=1` (NDK 27, Bionic DNS + osadzony mobilny Next.js UI z dolną nawigacją i responsywnym czatem): `libartex_server.so`.
   - Natywny **PostgreSQL 18.7** uruchamiany bezpośrednio z read-only `nativeLibraryDir` (`libpostgres.so`, `libpsql.so`, w 100% zgodny z W^X `targetSdk=35`) + naprawa `memfd_create` (`android-runtime/pg-memfd-shmem.c` -> `libandroid-shmem.so`) + czysty szablon klastra `pg-template.tar.gz` (zero `initdb` na urządzeniu, automatyczne losowe hasła `scram-sha-256`, `listen_addresses = ''`, prywatny Unix socket `0700`).
   - Wbudowany `ApkContentProvider` (`content://com.artex.app.installer/executor.apk`) + ekran 1-kliknięciowej instalacji wbudowanego `artex-executor-arm64.apk` przez systemowy PackageInstaller (offline, bez ADB).
   - Jednorazowy serwer HTTP na `127.0.0.1` z losowym tokenem 128-bit automatycznie przesyłający wbudowane archiwum `artex-debian-toolbox.tar.gz` (`216 MB`, zweryfikowane SHA-256) do Executora przy pierwszym uruchomieniu.
   - Deklaruje uprawnienie signature-level `com.artex.permission.CONTROL_EXECUTOR` (oba APK podpisane tym samym certyfikatem).

2. **Izolowany Executor (`com.artex.executor`, `targetSdk=35`, nie-debuggable, headless — brak ikony na pulpicie, UID `10264`) + PRoot Debian 12 Toolbox:**
   - Uruchamiany automatycznie przez `com.artex.app` (usługa `ExecutorService` chroniona przez `com.artex.permission.CONTROL_EXECUTOR`, `foregroundServiceType="specialUse"`).
   - Przy pierwszym starcie pobiera `artex-debian-toolbox.tar.gz` z `com.artex.app`, weryfikuje SHA-256, rozpakowuje rootfs Debiana 12 Bookworm (w tym symlink `/usr/local/bin/python -> /usr/bin/python3` dla `sqlmap`) i uruchamia statyczny `libartex_executor.so` w PRoot bez `-0`.
   - **Zmierzone czasy na S24 Ultra (Android 17, po `pm clear` obu pakietów):**
     - Pierwsze uruchomienie na czysto (rozpakowanie PG 18.7 + SCRAM + przesłanie i weryfikacja SHA-256 216 MB Debiana 12 + rozpakowanie rootfs + PRoot + `IsolationSelfTest` + migracje DB + `/api/health`): **9,11 s**.
     - Kolejny start / odzyskiwanie po `am force-stop`: **2,0 s**.
   - **Warstwa `Executor RPC` (branch `feat/android-remote-executor` w `source/`):** wzajemny handshake HMAC-SHA256, ramkowany transport z PTY (`SIGWINCH`), `kill(-pgid, SIGKILL)` na EOF, zdalne `filetools` (`os.Root`), zdalne `ingest_bbot` / `ingest_scan_output`, zdalne custom Python tools, zdalne MCP stdio oraz fail-closed `IsolationSelfTest` (`server_uid=10306` ≠ `exec_uid=10264`, `same_kernel=true`).
   - **Toolbox Debian 12 (`artex-debian-toolbox.tar.gz`, `216 MB`, SHA-256 `ef26ff9237b04b3cb7403c0e51cb1934de049fc833d797dcfc1d2afff5e5d29e`):** `bash 5.2`, `python3 3.11.2` (+ `requests`, `bs4`, `lxml`, `yaml`, `jinja2`), `nmap 7.93`, `nuclei v3.11.1`, `httpx v1.12.0`, `subfinder v2.17.0`, `katana v1.8.0`, `ffuf 2.3.0`, `dalfox v3.2.4`, `sqlmap 1.9.9`, `ripgrep 13.0.0`, `jq 1.6`, `dnsutils`, `netcat-openbsd`, `whois`, `openssh-client`, `sqlite3`, `xxd`.
   - Wydajność Pythona (`10^7` iteracji) wewnątrz PRoot Debian 12 Executora: **1,019 s** (~95% natywnego Snapdragon 8 Gen 3, ponad **26×–45× szybciej** niż QEMU TCG).
   - **Poprzednia faza (Termux Control Plane):** w pełni zastąpiona przez samodzielny `com.artex.app` — Termux nie jest już wymagany.

## Twarde pomiary z S24 Ultra: Dual-UID (A) vs QEMU TCG (B)

| Metryka | **Wariant A: Dual-UID (natywny)** | **Wariant B: Pełny QEMU Debian 13 (TCG)** | Zysk A vs B |
|---|---|---|---|
| **IsolationSelfTest** | **PASS** (`server_uid=10034` ≠ `exec_uid=10056`, bez flagi bypass) | **PASS** (`root` -> `uid 10001`, bez flagi bypass) | Oba prawdziwe |
| **PostgreSQL `pgbench` (4 klientów, 15 s)** | **1 185,0 TPS** (średnie opóźnienie `3,38 ms`) | `43,4 TPS` (średnie opóźnienie `92,1 ms`) | **27,3× szybciej** |
| **PostgreSQL `pgbench -i -s 5` (500k wierszy)** | **0,69 s** | `29,30 s` | **42,5× szybciej** |
| **Python CPU (`10^6` iteracji)** | **0,097 s** (`0,969 s` dla `10^7`) | `2,701 s` (`cortex-a72`) / `4,600 s` (`max,pauth-impdef=on`) | **27,8×–47,4× szybciej** |
| **Start ARTEX (cold start)** | **1 s** | `63 s` (plus ~4 min boot VM) | **~60× szybciej** |
| **`/api/health` p50 (20 żądań)** | **1,26 ms** (min `1,09 ms`) | `25,7 ms` (min `14,3 ms`) | **20,4× szybciej** |
| **UI `/setup`** | HTTP 200 (`19 243 B` HTML) | HTTP 200 | Pełny UI w obu |

## Zweryfikowana granica bezpieczeństwa (testy adwersarialne z UID `10056`)

Wykonane na żywo przez uwierzytelniony kanał RPC (`__artex-exec-drop`) jako proces agenta `u0_a56`:
- `cat /data/data/com.termux/files/home/artex-cp/config.json` → `Permission denied`
- `cat /data/data/com.termux/files/home/artex-cp/keys/jwt.key` → `Permission denied`
- `ls /data/data/com.termux/files/home/artex-pgsock` → `Permission denied` (i potwierdzony brak portu TCP 5432)
- `cat /proc/<CP_PID>/environ` → `No such file or directory` (`hidepid`)
- `touch /proc/self/exe` → `Read-only file system` (niezmienna binarka daemona w `nativeLibraryDir`)
- `cmd activity start-service com.termux/.app.RunCommandService` → `SecurityException: Permission Denial`
- `content read --uri content://com.termux.files/...` → odmowa (brak danych)
- Błędny klucz HMAC → natychmiastowa odmowa `exit 126` (`remote executor authentication failed`, zero fallbacku lokalnego).

## Zidentyfikowane uwagi operacyjne i kolejne kroki

1. **Phantom Process Killer (Android 17):** domyślnie na S24 Ultra `max_phantom_processes=32`. Został wyłączony przez ADB (`settings put global settings_enable_monitor_phantom_procs false`); po restarcie telefonu należy potwierdzić trwałość tego ustawienia.
2. **Termux debuggable (`run-as com.termux`):** oficjalny APK Termuksa z GitHuba ma flagę `DEBUGGABLE`. Przed wprowadzeniem produkcyjnych kluczy LLM i realnych sekretów należy wyłączyć Wireless Debugging albo przejść na build release z F-Droid (wraz z F-Droid `Termux:API`).
3. **Narzędzia pentestowe po stronie Executora:** `com.artex.executor` ma już wsparcie dla opcjonalnego wrappera `filesDir/proot-launch.sh` — można tam rozpakować rootfs Debiana ARM64 + `libproot.so` (PRoot działa wyłącznie jako userland narzędzi w UID `10056`, bez wpływu na granicę izolacji Control Plane).
4. **Widoczność katalogu głównego `/sdcard`:** przy `targetSdk=28` `ls /sdcard` wypisuje nazwy katalogów najwyższego poziomu (Android FUSE bez `READ_EXTERNAL_STORAGE` nie daje dostępu do plików prywatnych innych aplikacji, ale warto unikać trzymania jakichkolwiek sekretów ARTEX na `/sdcard`).
5. **Wariant B (QEMU Debian 13):** zachowany w pełni działający i wyłączony na dysku Termuksa (`~/artex-vm.qcow2`, `~/start-artex-vm.sh`) jako środowisko awaryjne lub do narzędzi niekompatybilnych z PRoot.
6. **Wi-Fi / ESP32:** do podpięcia po stronie Control Plane (`Termux:API` lub osobny moduł Androida), nigdy w UID Executora.

## Pliki projektu

- `source/` (branch `feat/android-remote-executor`): implementacja `Executor RPC` (`server/execremote.go`, `agent/filetools_remote.go`, integracja w `execpriv*.go`, `isolation*.go`, `customtool.go`, `cmd/artex/main.go`).
- `executor-apk/`: minimalny projekt Android `com.artex.executor` + skrypt budujący `build-apk.ps1`.
- `android-runtime/`: `pg-memfd-shmem.c` (fix PostgreSQL dla Androida 17), `start-artex-dualuid.sh`, `stop-artex-dualuid.sh`.
- `out/`: `artex-android-arm64-embedded`, `artex-linux-arm64-embedded`, `artex-executor-arm64.apk`.
