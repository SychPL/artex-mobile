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
$aapt2 = Join-Path $bt 'aapt2.exe'
$d8 = Join-Path $bt 'd8.bat'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'

$serverBin = 'C:\Projekty\ArtexAndroidPort\out\artex-android-arm64-embedded'
if (-not (Test-Path $serverBin)) {
    throw "Missing native android/arm64 ARTEX server binary: $serverBin"
}

$keystore = 'C:\Projekty\ArtexAndroidPort\executor-apk\artex-executor-local.jks'
if (-not (Test-Path $keystore)) {
    throw "Missing shared ARTEX signing keystore: $keystore (build executor-apk first)"
}

$jniSrc = Join-Path $root 'jniLibs\arm64-v8a'
$assetsSrc = Join-Path $root 'assets'
foreach ($req in @('pg-template.tar.gz', 'pg-share.tar.gz', 'artex-debian-toolbox.tar.gz', 'artex-debian-toolbox.sha256', 'artex-executor-arm64.apk')) {
    if (-not (Test-Path (Join-Path $assetsSrc $req))) {
        throw "Missing required offline installer asset: $assetsSrc\$req"
    }
}

$build = Join-Path $root 'build'
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Force -Path "$build\classes", "$build\dex", "$build\apk\lib\arm64-v8a" | Out-Null

# 1. Compile Android resources (custom adaptive & mipmap launcher icons) and link manifest & assets into base APK.
#    Store .gz and .apk uncompressed (-0) so packaging is fast and AssetFileDescriptor.openFd() works directly!
$resSrc = Join-Path $root 'res'
$linkArgs = @('link', '--manifest', (Join-Path $root 'AndroidManifest.xml'), '-A', $assetsSrc, '-0', '.gz', '-0', '.apk', '-I', $androidJar, '-o', "$build\base.apk", '--auto-add-overlay')
if (Test-Path $resSrc) {
    & $aapt2 compile --dir $resSrc -o "$build\res.zip"
    if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }
    $linkArgs += "$build\res.zip"
}
& $aapt2 @linkArgs
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

# 2. Compile Java sources
$javaFiles = Get-ChildItem -Path (Join-Path $root 'src') -Recurse -Filter '*.java' | ForEach-Object { $_.FullName }
& $javac -source 11 -target 11 -classpath $androidJar -d "$build\classes" $javaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

# 3. Convert .class -> classes.dex
$classFiles = Get-ChildItem -Path "$build\classes" -Recurse -Filter '*.class' | ForEach-Object { $_.FullName }
& $d8 --min-api 24 --lib $androidJar --output "$build\dex" $classFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

# 4. Assemble APK zip with classes.dex + embedded ARTEX + embedded PostgreSQL 18.7
Copy-Item "$build\base.apk" "$build\unsigned.zip"
Copy-Item "$build\dex\classes.dex" "$build\apk\classes.dex"
Copy-Item $serverBin "$build\apk\lib\arm64-v8a\libartex_server.so"
foreach ($so in (Get-ChildItem $jniSrc -Filter '*.so')) {
    Copy-Item $so.FullName (Join-Path "$build\apk\lib\arm64-v8a" $so.Name)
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

# 6. Sign with the EXACT SAME certificate as com.artex.executor (enables signature permission!)
$outApk = 'C:\Projekty\ArtexAndroidPort\out\ARTEX-installer-arm64.apk'
& $apksigner sign --ks $keystore --ks-key-alias artex-executor --ks-pass pass:artexlocal --key-pass pass:artexlocal --out $outApk "$build\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

& $apksigner verify --print-certs $outApk
Get-Item $outApk | Select-Object FullName, Length
