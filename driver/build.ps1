<#
Сборка драйвера avkm.sys (этап 15) без Visual Studio.

Заголовки и библиотеки WDK — из официальных NuGet-пакетов Microsoft (Microsoft.Windows.WDK.x64 и
Microsoft.Windows.SDK.CPP), компилятор clang и компоновщик lld — из пакета ziglang (PyPI). Всё скачивается
в -Tools один раз (около 380 МБ загрузки, 270 МБ на диске; архивы после распаковки удаляются), версии и SHA-256 закреплены ниже. В систему ничего
не устанавливается.

Результат подписывается самодельным тестовым сертификатом (хранилище «Личное» текущего пользователя):
такой драйвер Windows загрузит только в тестовом режиме подписи (bcdedit /set testsigning on) — то есть в
виртуальной машине. Подпись настоящим сертификатом (EV + портал Microsoft) этот скрипт не делает.

  .\driver\build.ps1                          → %USERPROFILE%\AntivirusBuild\driver\avkm.sys
  .\driver\build.ps1 -Out D:\vmshare
#>
param(
    [string]$Out = (Join-Path $env:USERPROFILE "AntivirusBuild\driver"),
    [string]$Tools = (Join-Path $env:USERPROFILE "AntivirusBuild\driver-tools")
)
$ProgressPreference = "SilentlyContinue"            # иначе Invoke-WebRequest в PowerShell 5.1 качает в разы дольше
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Kit = "10.0.28000.3231"
$KitVer = "10.0.28000.0"
$Packages = @(
    @{ Id = "microsoft.windows.wdk.x64"; Sha256 = "47BBA11323E1B3A5E2D3B2F1B055FD3BAFFB6D9A8F1055C325B714FB0A744666"
       Take = @("c/Include/$KitVer/km/", "c/Lib/$KitVer/km/x64/") },
    @{ Id = "microsoft.windows.sdk.cpp"; Sha256 = "BD4D044D4EBDE9841FCB89572F803ECF617F13740C433A87A5C1BAB6E275FECE"
       Take = @("c/Include/$KitVer/shared/") }
)
$ZigWheel = @{
    Url = "https://files.pythonhosted.org/packages/c8/6c/2013114fa780f0cf490cdc98bdd5bf7dce706a5dbd86e50ec4132cf7d4b1/ziglang-0.17.1-py3-none-win_amd64.whl"
    Sha256 = "69C3DFC3AFF6A297EC4017AA904782C0E450EB988982D7F675D83EDCE27526FB"
}
$CertSubject = "CN=Antivirus avkm test signing"

function Get-Verified([string]$Url, [string]$File, [string]$Sha256) {
    if ((Test-Path $File) -and (Get-FileHash $File -Algorithm SHA256).Hash -eq $Sha256) { return }
    Write-Host "Загрузка $Url"
    Invoke-WebRequest -Uri $Url -OutFile $File -UseBasicParsing -ErrorAction Stop
    $got = (Get-FileHash $File -Algorithm SHA256).Hash
    if ($got -ne $Sha256) {
        Remove-Item $File
        throw "SHA-256 файла $File не совпал с ожидаемым ($got) — загрузка повреждена или подменена"
    }
}

function Expand-Part([string]$Zip, [string]$Dest, [string[]]$Prefixes) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        foreach ($e in $z.Entries) {
            $path = $e.FullName
            if (-not $e.Name -or $path.Contains("..") -or -not ($Prefixes | Where-Object { $path.StartsWith($_) })) { continue }
            $target = Join-Path $Dest $path
            New-Item -ItemType Directory -Force -Path (Split-Path $target) -ErrorAction Stop | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $target, $true)
        }
    } finally { $z.Dispose() }
}

function Invoke-Tool([string]$What) {
    if ($LASTEXITCODE) { throw "$What не удалась (код $LASTEXITCODE)" }
}

New-Item -ItemType Directory -Force -Path $Tools, $Out -ErrorAction Stop | Out-Null
$kitDir = Join-Path $Tools "kit-$Kit"
if (-not (Test-Path (Join-Path $kitDir ".done"))) {
    foreach ($p in $Packages) {
        $file = Join-Path $Tools "$($p.Id).$Kit.nupkg"
        Get-Verified "https://api.nuget.org/v3-flatcontainer/$($p.Id)/$Kit/$($p.Id).$Kit.nupkg" $file $p.Sha256
        Expand-Part $file $kitDir $p.Take
        Remove-Item $file
    }
    New-Item -ItemType File -Path (Join-Path $kitDir ".done") -Force | Out-Null
}
$zigDir = Join-Path $Tools "zig-0.17.1"
if (-not (Test-Path (Join-Path $zigDir ".done"))) {
    $file = Join-Path $Tools "ziglang-0.17.1-win_amd64.whl"
    Get-Verified $ZigWheel.Url $file $ZigWheel.Sha256
    Expand-Part $file $zigDir @("ziglang/zig.exe", "ziglang/lib/include/")    # clang, lld и встроенные заголовки clang
    Remove-Item $file
    New-Item -ItemType File -Path (Join-Path $zigDir ".done") -Force | Out-Null
}

$zig = Join-Path $zigDir "ziglang\zig.exe"
$inc = Join-Path $kitDir "c\Include\$KitVer"
$lib = Join-Path $kitDir "c\Lib\$KitVer\km\x64"
$obj = Join-Path $Out "avkm.obj"
$sys = Join-Path $Out "avkm.sys"

# Заголовки WDK — системные (-isystem): -Werror строг к коду драйвера, а не к предупреждениям clang о них.
# Без /GS в своём коде; aux_klib.lib собран с /GS — cookie ставит GsDriverEntry из BufferOverflowFastFailK.lib.
# NTDDI 0x0A000008 — Windows 10 2004: ниже нет ExAllocatePool2.
& $zig clang -target x86_64-pc-windows-msvc -nostdinc -isystem (Join-Path $zigDir "ziglang\lib\include") `
    -isystem "$inc\km\crt" -isystem "$inc\km" -isystem "$inc\shared" `
    -D_AMD64_ -DAMD64 -D_WIN64 -D_KERNEL_MODE "-DNTDDI_VERSION=0x0A000008" "-D_WIN32_WINNT=0x0A00" "-DWINVER=0x0A00" `
    -fms-extensions -fms-compatibility "-fms-compatibility-version=19.40" -fno-stack-protector -O2 `
    -Wall -Wextra -Werror -Wno-unknown-pragmas -c (Join-Path $PSScriptRoot "avkm.c") -o $obj
Invoke-Tool "Компиляция"
& $zig lld-link -driver "-subsystem:native,10.0" -entry:GsDriverEntry -nodefaultlib -machine:x64 -release `
    -tsaware:no "-section:INIT,ERD" "-out:$sys" $obj `
    "$lib\BufferOverflowFastFailK.lib" "$lib\ntoskrnl.lib" "$lib\hal.lib" "$lib\aux_klib.lib" "$lib\wdmsec.lib"
Invoke-Tool "Компоновка"
Remove-Item $obj -ErrorAction SilentlyContinue

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -eq $CertSubject | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $CertSubject -CertStoreLocation Cert:\CurrentUser\My `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3) -ErrorAction Stop
}
$sig = Set-AuthenticodeSignature -FilePath $sys -Certificate $cert -HashAlgorithm SHA256
if (-not $sig.SignerCertificate) { throw "подпись не поставлена: $($sig.StatusMessage)" }
Export-Certificate -Cert $cert -FilePath (Join-Path $Out "avkm-test.cer") -ErrorAction Stop | Out-Null

Write-Host ""
Write-Host "Готово: $sys ($([math]::Round((Get-Item $sys).Length / 1KB)) КБ), подписан тестовым сертификатом $CertSubject"
Write-Host "Дальше — только в виртуальной машине (README, раздел 7 «Драйвер ядра»):"
Write-Host "  bcdedit /set testsigning on  (Secure Boot в настройках ВМ выключен), перезагрузка"
Write-Host "  avscan driver load <путь>\avkm.sys  →  avscan rootkit  →  avscan driver unload"
