<#
.SYNOPSIS
  Сборка антивируса в .exe (PyInstaller) — этап 14.

.DESCRIPTION
  Результат — папка <Out>\dist\Antivirus: avgui.exe (окно и монитор в трее), avscan.exe (консоль), avpe.exe
  (разборщик EXE/DLL для проверки файлов, запускается программой) и _internal (Python, библиотеки, встроенные
  правила). Python на целевом компьютере не нужен. Папку можно переносить целиком; установка в Program Files с закрытием прав — avscan.exe install из консоли администратора (см. README).
  Если есть Inno Setup 6.5.2+ (бесплатный, https://jrsoftware.org/isdl.php), собирается и установщик
  <Out>\Algoritmi-Antivirus-Setup.exe (packaging\setup.iss): двойной щелчок → UAC → avscan.exe install.
  Нужен Rust (rustup, инструменты GNU): из native\ собирается модуль avnative (энтропия и другие тяжёлые
  вычисления). Права администратора для сборки не нужны. По умолчанию сборка идёт вне OneDrive: синхронизация тысяч мелких
  файлов замедляет её и может держать файлы занятыми.
  Стандартный ключ abuse.ch (если пользователь не задал свой) берётся из <Out>\abusech.key и кладётся рядом с .exe.
  В репозитории его нет: он попал бы в историю git и в OneDrive. Нет файла — программа без стандартного ключа.
  Канал баз настроен (этап 16, release.ps1 bases-init) — ключ в сборку не кладётся: базы собирает GitHub Actions.
  Подпись кода: если задан отпечаток сертификата (-SignCert или одна строка в
  %USERPROFILE%\AntivirusKeys\codesign-thumbprint.txt), avgui.exe, avscan.exe и avpe.exe подписываются до проверки
  сборки и до хэшей выпуска, установщик — самим Inno Setup (packaging\sign.ps1). Без отпечатка — сборка без подписи.

.EXAMPLE
  .\packaging\build.ps1
  .\packaging\build.ps1 -Out D:\Build
#>
param(
    [string]$Python = "$env:USERPROFILE\.venvs\antivirus\Scripts\python.exe",
    [string]$Out = "$env:USERPROFILE\AntivirusBuild",
    [string]$Iscc = "",         # компилятор Inno Setup; по умолчанию — из записи установленного Inno Setup 6
    [string]$SignCert = ""      # отпечаток сертификата подписи кода (см. .DESCRIPTION)
)
$thumbFile = Join-Path $env:USERPROFILE "AntivirusKeys\codesign-thumbprint.txt"
if (-not $SignCert -and (Test-Path $thumbFile)) { $SignCert = (Get-Content $thumbFile -TotalCount 1).Trim() }
$sign = Join-Path $PSScriptRoot "sign.ps1"
# Без $ErrorActionPreference = "Stop": PowerShell 5.1 тогда считает ошибкой любую строку программы в stderr
# (PyInstaller пишет туда журнал). Успех внешних программ проверяется по коду выхода.
if (-not (Test-Path $Python)) { throw "Нет Python $Python — создайте окружение (README, «Установка») или укажите -Python" }

& $Python -c "import importlib.util, sys; sys.exit(importlib.util.find_spec('PyInstaller') is None)"
if ($LASTEXITCODE) {
    Write-Host "Ставлю PyInstaller…"
    & $Python -m pip install --disable-pip-version-check "pyinstaller>=6.10"
    if ($LASTEXITCODE) { throw "PyInstaller не установлен" }
}

$work = Join-Path $Out "work"
$dist = Join-Path $Out "dist"
New-Item -ItemType Directory -Force $work -ErrorAction Stop | Out-Null

# Модуль на Rust (native\ → avnative) собирается и ставится в окружение до PyInstaller — тот берёт его оттуда.
# Rust — с инструментами GNU, Visual Studio не нужна (README, «Установка»). Компоновщик GNU не открывает пути с
# нелатинскими буквами, поэтому папка сборки Rust — в $Out, вне папки проекта.
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path (Join-Path $cargoBin "cargo.exe"))) { throw "Нет Rust (cargo) — установите его по README, раздел «Установка»" }
    $env:PATH = "$cargoBin;$env:PATH"
}
& $Python -c "import importlib.util, sys; sys.exit(importlib.util.find_spec('maturin') is None)"
if ($LASTEXITCODE) {
    Write-Host "Ставлю maturin…"
    & $Python -m pip install --disable-pip-version-check "maturin>=1.9.4,<2"
    if ($LASTEXITCODE) { throw "maturin не установлен" }
}
$env:PATH = "$(Split-Path $Python);$env:PATH"          # maturin при сборке запускает сам себя по имени
$env:CARGO_TARGET_DIR = Join-Path $Out "native-target"
if ($env:CARGO_TARGET_DIR -match '[^\x00-\x7F]') {
    throw "Папка сборки $Out — только латиницей: компоновщик Rust (GNU) не открывает пути с другими буквами"
}
& $Python -m pip install --disable-pip-version-check --no-build-isolation --force-reinstall --no-deps `
    (Join-Path $PSScriptRoot "..\native")
if ($LASTEXITCODE) { throw "Модуль на Rust (native) не собран (код $LASTEXITCODE)" }
$icon = Join-Path $work "antivirus.ico"
& $Python (Join-Path $PSScriptRoot "make_icon.py") $icon
if ($LASTEXITCODE) { throw "Значок не создан" }

$env:AV_ICON = $icon
# PyInstaller отказывается работать из C:\Windows\System32 (туда открывается PowerShell администратора):
# запускаем из рабочей папки, пути в antivirus.spec — от SPECPATH, от текущей папки не зависят
Push-Location $work
try {
    & $Python -m PyInstaller --noconfirm --clean --log-level WARN --distpath $dist --workpath $work `
        (Join-Path $PSScriptRoot "antivirus.spec")
} finally { Pop-Location }
if ($LASTEXITCODE) { throw "Сборка PyInstaller не удалась (код $LASTEXITCODE)" }

$app = Join-Path $dist "Antivirus"
$key = Join-Path $Out "abusech.key"
# Канал баз настроен (release.ps1 bases-init: в update_mirrors.json есть "bases") — ключ abuse.ch программе не нужен
$mirrors = Join-Path $PSScriptRoot "..\avcore\update_mirrors.json"
$channel = (Test-Path $mirrors) -and ((Get-Content $mirrors -Raw) -match '"bases"')
if ($channel) { Write-Host "Канал баз настроен — abusech.key в сборку не кладётся" }
elseif (Test-Path $key) { Copy-Item $key (Join-Path $app "abusech.key") -Force -ErrorAction Stop }
else { Write-Host "Нет $key — программа собирается без стандартного ключа abuse.ch" }
# подпись — до проверки ниже (подписанный exe должен запускаться) и до хэшей выпуска (release.py считает их после)
if ($SignCert) {
    foreach ($exe in "avgui.exe", "avscan.exe", "avpe.exe") {
        & $sign -Thumbprint $SignCert -Path (Join-Path $app $exe)
        if (-not $?) { throw "Не подписан $exe" }
    }
    Write-Host "avgui.exe, avscan.exe и avpe.exe подписаны (сертификат $SignCert)"
} else { Write-Host "Без подписи кода: нет отпечатка сертификата (-SignCert или $thumbFile)" }
# Проверка сборки: avscan.exe запускается, видит встроенные правила и базу (отдельная папка данных — не трогать
# настоящую %ProgramData%\Antivirus)
$smoke = Join-Path $work "smoke-data"
$info = & (Join-Path $app "avscan.exe") --data-dir $smoke info
if ($LASTEXITCODE) { throw "avscan.exe info завершился с кодом $LASTEXITCODE" }
if (-not ($info -match "eicar")) { throw "В собранной программе нет встроенных правил (rules\eicar.yar):`n$($info -join "`n")" }
# строка info «Ключ abuse.ch: стандартный (abusech.key)»; сверка по латинице — PowerShell 5.1 искажает кириллицу из вывода
if (-not $channel -and (Test-Path $key) -and -not ($info -match "\(abusech\.key\)")) { throw "Собранная программа не видит abusech.key" }
# самопроверка, как перед переключением версии: все модули и окно загружаются, разборщик avpe.exe запускается и отвечает
& (Join-Path $app "avscan.exe") --data-dir $smoke selftest | Out-Null
if ($LASTEXITCODE) { throw "avscan.exe selftest завершился с кодом $LASTEXITCODE" }

if (-not $Iscc) {
    $Iscc = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1",
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1" |
        ForEach-Object { (Get-ItemProperty $_ -ErrorAction SilentlyContinue).InstallLocation } | Where-Object { $_ } |
        ForEach-Object { Join-Path $_ "ISCC.exe" } | Where-Object { Test-Path $_ } | Select-Object -First 1
}
# имя программы и версия — из avcore\__init__.py (APP_NAME, __version__); имя файла — как SETUP_FILE там же
$init = Get-Content (Join-Path $PSScriptRoot "..\avcore\__init__.py") -Raw -Encoding UTF8
$name = [regex]::Match($init, 'APP_NAME = "([^"]+)"').Groups[1].Value
$setup = Join-Path $Out (($name -replace ' ', '-') + "-Setup.exe")
if ($Iscc) {
    Write-Host "Собираю установщик (Inno Setup, 1–2 минуты)…"
    $version = [regex]::Match($init, '__version__ = "([^"]+)"').Groups[1].Value
    # подпись установщика — директивой SignTool (setup.iss): Inno подписывает и свои временные копии Setup
    $signArgs = if ($SignCert) { "/DSignCert=$SignCert", "/DSignScript=$sign", '/Sbyparam=$p' } else { @() }
    & $Iscc /Q "/O$Out" "/DDist=$app" "/DAppName=$name" "/DAppVersion=$version" "/DIcon=$icon" @signArgs `
        (Join-Path $PSScriptRoot "setup.iss")
    if ($LASTEXITCODE) { throw "Установщик не собран (ISCC, код $LASTEXITCODE)" }
}

$size = (Get-ChildItem $app -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
Write-Host ""
Write-Host ("Готово: {0} ({1:N0} МБ)" -f $app, $size)
Write-Host "  Запуск без установки: $app\avgui.exe"
if ($Iscc) {
    Write-Host ("  Установщик: {0} ({1:N0} МБ) — двойной щелчок, попросит права администратора" -f $setup,
                ((Get-Item $setup).Length / 1MB))
} else {
    Write-Host "  Установщик не собран: нет Inno Setup 6 (https://jrsoftware.org/isdl.php)"
}
Write-Host "  Установка из консоли от имени администратора: & '$app\avscan.exe' install"
