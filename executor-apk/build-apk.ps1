$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sdk = 'C:\Users\Mateusz\AppData\Local\Android\Sdk'
$bt = Join-Path $sdk 'build-tools\35.0.1'
$androidJar = Join-Path $sdk 'platforms\android-35\android.jar'
$jdkHome = 'C:\Program Files\Android\Android Studio\jbr'
$jdkBin = Join-Path $jdkHome 'bin'
$env:JAVA_HOME = $jdkHome
$env:PATH = "$jdkBin;$env:PATH"
$javac = Join-Path $jdkBin 'javac.exe'
$keytool = Join-Path $jdkBin 'keytool.exe'
$aapt2 = Join-Path $bt 'aapt2.exe'
$d8 = Join-Path $bt 'd8.bat'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'

# Static linux/arm64 binary (CGO_ENABLED=0) runs cleanly BOTH inside Debian PRoot
# (glibc rootfs) AND directly on Android!
$executorBin = 'C:\Projekty\ArtexAndroidPort\out\artex-linux-arm64-embedded'
if (-not (Test-Path $executorBin)) {
    throw "Missing static linux/arm64 executor binary: $executorBin"
}

$jniSrc = Join-Path $root 'jniLibs\arm64-v8a'
$requiredLibs = @('libproot.so','libproot_loader.so','libproot_loader32.so','libtalloc.so','libandroid-shmem.so')
foreach ($lib in $requiredLibs) {
    if (-not (Test-Path (Join-Path $jniSrc $lib))) {
        throw "Missing jniLib: $(Join-Path $jniSrc $lib)"
    }
}

$build = Join-Path $root 'build'
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Force -Path "$build\classes", "$build\dex", "$build\apk\lib\arm64-v8a" | Out-Null

# 1. Link manifest & resources into base APK
& $aapt2 link --manifest (Join-Path $root 'AndroidManifest.xml') -I $androidJar -o "$build\base.apk" --auto-add-overlay
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

# 2. Compile Java sources
$javaFiles = Get-ChildItem -Path (Join-Path $root 'src') -Recurse -Filter '*.java' | ForEach-Object { $_.FullName }
& $javac -source 11 -target 11 -classpath $androidJar -d "$build\classes" $javaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

# 3. Convert .class -> classes.dex
$classFiles = Get-ChildItem -Path "$build\classes" -Recurse -Filter '*.class' | ForEach-Object { $_.FullName }
& $d8 --min-api 24 --lib $androidJar --output "$build\dex" $classFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

# 4. Assemble APK zip with classes.dex and all read-only arm64-v8a native libs
Copy-Item "$build\base.apk" "$build\unsigned.zip"
Copy-Item "$build\dex\classes.dex" "$build\apk\classes.dex"
Copy-Item $executorBin "$build\apk\lib\arm64-v8a\libartex_executor.so"
foreach ($lib in $requiredLibs) {
    Copy-Item (Join-Path $jniSrc $lib) (Join-Path "$build\apk\lib\arm64-v8a" $lib)
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open("$build\unsigned.zip", [System.IO.Compression.ZipArchiveMode]::Update)
try {
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$build\apk\classes.dex", "classes.dex", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    foreach ($so in (Get-ChildItem "$build\apk\lib\arm64-v8a" -Filter '*.so')) {
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $so.FullName, "lib/arm64-v8a/$($so.Name)", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
} finally {
    $zip.Dispose()
}

# 5. Zipalign
& $zipalign -f -p 4 "$build\unsigned.zip" "$build\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

# 6. Sign APK
$keystore = Join-Path $root 'artex-executor-local.jks'
if (-not (Test-Path $keystore)) {
    & $keytool -genkeypair -v -keystore $keystore -alias artex-executor -keyalg RSA -keysize 2048 -validity 3650 -storepass artexlocal -keypass artexlocal -dname "CN=ARTEX Local Executor, O=Local"
    if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
}

$outApk = 'C:\Projekty\ArtexAndroidPort\out\artex-executor-arm64.apk'
& $apksigner sign --ks $keystore --ks-key-alias artex-executor --ks-pass pass:artexlocal --key-pass pass:artexlocal --out $outApk "$build\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

& $apksigner verify --print-certs $outApk
Get-Item $outApk | Select-Object FullName, Length
