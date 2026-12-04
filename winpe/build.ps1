<#
.SYNOPSIS
  Загрузочная флешка (или ISO) WinPE с антивирусом для офлайн-проверки — этап 9.

.DESCRIPTION
  Компьютер загружается с флешки в WinPE (мини-Windows от Microsoft, подписана — работает с Secure Boot),
  а проверяемая Windows лежит на диске выключенной: её руткит не запущен и ничего не скрывает.
  Python, программа и базы кладутся на флешку в папку \AV (не в образ WinPE): базы обновляются простым
  копированием, образ не нужно пересобирать. При загрузке startnet.cmd находит \AV и открывает меню.

  Нужно (только для -Iso/-Usb): Windows ADK (компонент Deployment Tools) и надстройка Windows PE add-on —
  https://learn.microsoft.com/windows-hardware/get-started/adk-install ; права администратора.
  -Stage собирает только папку \AV (переносной Python + программа + базы) — без ADK и без прав администратора.

.EXAMPLE
  .\build.ps1 -Iso C:\AVPE\avpe.iso       # ISO для виртуальной машины (Hyper-V 2-го поколения)
  .\build.ps1 -Usb E:                     # флешка E: будет ПОЛНОСТЬЮ стёрта (спросит подтверждение)
  .\build.ps1 -Stage D:\AV                # только папка \AV — например, дописать на уже готовую флешку
#>
param(
    [string]$Iso,
    [string]$Usb,
    [string]$Stage,
    [string]$Work = "$env:SystemDrive\AVPE",
    [string]$Python = "$env:USERPROFILE\.venvs\antivirus\Scripts\python.exe",
    [string]$DataDir = "$env:ProgramData\Antivirus",
    [string]$Lang = "ru-ru"
)
$ErrorActionPreference = "Stop"
if (-not ($Iso -or $Usb -or $Stage)) { throw "Укажите -Iso <файл.iso>, -Usb <буква флешки, например E:> или -Stage <папка>" }
$repo = Split-Path -Parent $PSScriptRoot

function Copy-Tree([string]$src, [string]$dst, [string[]]$xd = @(), [string[]]$xf = @()) {
    $a = @($src, $dst, "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:1", "/W:1")
    if ($xd) { $a += "/XD"; $a += $xd }
    if ($xf) { $a += "/XF"; $a += $xf }
    & robocopy.exe @a | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Не скопировано $src -> $dst (код robocopy $LASTEXITCODE)" }
    $global:LASTEXITCODE = 0        # 1–7 у robocopy — успех
}

function Build-AvFolder([string]$av) {
    # Переносной Python: сама установка (без тестов, IDLE, Tk, документации) + пакеты из venv (без pip и pytest)
    $info = & $Python -c "import sys, sysconfig, struct; print(sys.base_prefix); print(sysconfig.get_paths()['purelib']); print(struct.calcsize('P') * 8)"
    if ($LASTEXITCODE -or $info.Count -ne 3) { throw "Python не запустился: $Python" }
    $base, $site, $bits = $info
    if ($bits -ne "64") { throw "Нужен 64-битный Python (WinPE amd64), а $Python — $bits-битный" }
    Write-Host "Python: $base; пакеты: $site"
    Copy-Tree $base "$av\python" @("Doc", "include", "libs", "Scripts", "tcl", "test", "idlelib", "tkinter",
                                   "turtledemo", "ensurepip", "site-packages") @("_tkinter.pyd", "tcl86t.dll", "tk86t.dll", "*.chm")
    Copy-Tree $site "$av\python\Lib\site-packages" @("_pytest", "pytest*", "pluggy*", "iniconfig*", "pip", "pip-*",
                                                     "pygments*", "colorama*", "packaging*", "pythonwin", "adodbapi",
                                                     "isapi", "__editable__*", "avcore*") @("py.py", "*.chm", "__editable__*")
    # Программа и правила; базы — копия текущей папки данных (отчёты, карантин и резервные копии не нужны)
    Copy-Tree "$repo\avcore" "$av\app\avcore" @("__pycache__")
    Copy-Tree "$repo\rules" "$av\app\rules" @("__pycache__")
    Copy-Item "$repo\cli.py" "$av\app\" -Force
    Copy-Item "$PSScriptRoot\avscan.cmd", "$PSScriptRoot\menu.py" $av -Force
    if (Test-Path "$DataDir\av.db") {
        Copy-Tree $DataDir "$av\data" @("reports", "quarantine", "backup", "logs") @("*.tmp", "*.log")
        $db = Get-Item "$av\data\av.db"
        if ($db.Length -ge 4GB) { Write-Warning "av.db больше 4 ГБ — на флешку FAT32 (MakeWinPEMedia /UFD) не поместится" }
    } else {
        New-Item -ItemType Directory -Force "$av\data" | Out-Null
        Write-Warning "Базы не найдены в $DataDir — на флешке будут только встроенные правила. Сначала: avscan update"
    }
    $mb = [math]::Round(((Get-ChildItem $av -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB)
    Write-Host "Папка $av готова: $mb МБ"
}

if ($Stage) {
    Build-AvFolder $Stage
    return
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Сборка образа WinPE (DISM) требует прав администратора: запустите PowerShell от имени администратора"
}
$adk = "${env:ProgramFiles(x86)}\Windows Kits\10\Assessment and Deployment Kit"
$setenv = "$adk\Deployment Tools\DandISetEnv.bat"
$oc = "$adk\Windows Preinstallation Environment\amd64\WinPE_OCs"
if (-not (Test-Path $setenv) -or -not (Test-Path $oc)) {
    throw ("Не найден Windows ADK с надстройкой WinPE. Установите с https://learn.microsoft.com/windows-hardware/get-started/adk-install :`n" +
           "  1) «Windows ADK» — достаточно компонента Deployment Tools;`n  2) «Windows PE add-on for the Windows ADK».")
}

if ($Usb) {     # проверки ДО долгой сборки: стирать можно только USB-флешку, и только после подтверждения
    $letter = $Usb.TrimEnd("\").TrimEnd(":").ToUpper()
    $disk = Get-Partition -DriveLetter $letter | Get-Disk
    if ($disk.BusType -ne "USB" -or $disk.IsSystem -or $disk.IsBoot) {
        throw "${letter}: — не USB-флешка (шина $($disk.BusType), системный: $($disk.IsSystem)) — запись отменена"
    }
    Write-Host ("ВНИМАНИЕ: диск {0} ({1}, {2:N1} ГБ) будет ПОЛНОСТЬЮ стёрт." -f "${letter}:", $disk.FriendlyName, ($disk.Size / 1GB)) -ForegroundColor Yellow
    if ((Read-Host "Для подтверждения введите букву флешки ещё раз").Trim().TrimEnd(":").ToUpper() -ne $letter) { throw "Отменено" }
}
if (Test-Path $Work) { throw "Папка $Work уже есть — удалите её или укажите другую: -Work <папка>" }

function Invoke-Adk([string]$command) {
    cmd.exe /c "call `"$setenv`" >nul && $command"
    if ($LASTEXITCODE) { throw "Ошибка (код $LASTEXITCODE): $command" }
}
function Invoke-Dism([string[]]$a) {
    & dism.exe /English @a
    if ($LASTEXITCODE) { throw "DISM завершился с кодом ${LASTEXITCODE}: $a" }
}

Invoke-Adk "copype amd64 `"$Work`""
$mount = "$Work\mount"
Invoke-Dism "/Mount-Image", "/ImageFile:$Work\media\sources\boot.wim", "/Index:1", "/MountDir:$mount"
$ok = $false
try {
    # WMI + SecureStartup — для manage-bde (разблокировка дисков BitLocker); язык — если пакет есть в ADK
    $pkgs = "WinPE-WMI", "WinPE-SecureStartup"
    foreach ($p in $pkgs) {
        Invoke-Dism "/Image:$mount", "/Add-Package", "/PackagePath:$oc\$p.cab"
        if (Test-Path "$oc\en-us\${p}_en-us.cab") { Invoke-Dism "/Image:$mount", "/Add-Package", "/PackagePath:$oc\en-us\${p}_en-us.cab" }
    }
    if ($Lang -and (Test-Path "$oc\$Lang\lp.cab")) {
        Invoke-Dism "/Image:$mount", "/Add-Package", "/PackagePath:$oc\$Lang\lp.cab"
        foreach ($p in $pkgs) {
            if (Test-Path "$oc\$Lang\${p}_$Lang.cab") { Invoke-Dism "/Image:$mount", "/Add-Package", "/PackagePath:$oc\$Lang\${p}_$Lang.cab" }
        }
        Invoke-Dism "/Image:$mount", "/Set-AllIntl:$Lang"
    } elseif ($Lang) {
        Write-Warning "Языкового пакета WinPE $Lang нет в ADK — интерфейс WinPE останется английским (меню антивируса — по-русски)"
    }
    Invoke-Dism "/Image:$mount", "/Set-ScratchSpace:512"
    Copy-Item "$PSScriptRoot\startnet.cmd" "$mount\Windows\System32\startnet.cmd" -Force
    $ok = $true
} finally {
    Invoke-Dism "/Unmount-Image", "/MountDir:$mount", $(if ($ok) { "/Commit" } else { "/Discard" })
}

Build-AvFolder "$Work\media\AV"
if ($Iso) { Invoke-Adk "MakeWinPEMedia /ISO /F `"$Work`" `"$Iso`""; Write-Host "Готово: $Iso" -ForegroundColor Green }
if ($Usb) { Invoke-Adk "MakeWinPEMedia /UFD /F `"$Work`" ${letter}:"; Write-Host "Готово: флешка ${letter}:" -ForegroundColor Green }
Write-Host "Загрузитесь с носителя (меню загрузки — обычно F8/F11/F12/Esc). Откроется меню антивируса;"
Write-Host "команды вручную: avscan offline --list, avscan offline --quick. Обновить базы на флешке:"
Write-Host "  avscan update, затем .\build.ps1 -Stage <буква флешки>:\AV"
