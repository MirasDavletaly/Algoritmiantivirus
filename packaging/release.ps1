<#
.SYNOPSIS
  Выпуски антивируса для обновления из программы (этап 17) — для разработчика.

.DESCRIPTION
  init      — один раз: ключи подписи (%USERPROFILE%\AntivirusKeys, зашифрованы паролем), публичный репозиторий
              <Owner>/antivirus-updates на GitHub с Pages и онлайн-подписью (GitHub Actions). Нужен GitHub CLI:
              winget install GitHub.cli, затем gh auth login. Пишет avcore\update_root.json и update_mirrors.json —
              их нужно закоммитить и собрать программу (build.ps1): только такая сборка умеет обновляться.
  publish   — версия больше опубликованной: ставит __version__, собирает (build.ps1, заодно Antivirus-Setup.exe),
              проверяет сборку (selftest), публикует изменённые файлы и подписанный манифест. abusech.key не
              публикуется. Онлайн-подпись и выкладка на Pages — GitHub Actions, несколько минут.
  refresh   — переподписать targets.json (срок — год) без выпуска: раз в год, иначе программы перестанут доверять.
  prune     — оставить последние -Keep выпусков (лимит GitHub Pages — 1 ГБ).
  bases-init — один раз после init (повтор — смена ключа баз): базы угроз через подписанный канал (этап 16). Ключ
              баз — в секрет BASES_KEY (на диск не пишется), %USERPROFILE%\AntivirusBuild\abusech.key — в секрет
              ABUSECH_KEY, workflow bases.yml (сборка каждые 4 часа). Пишет avcore\update_mirrors.json — закоммитить
              и выпустить версию: с ней программа берёт базы из канала.

.EXAMPLE
  .\packaging\release.ps1 init -Owner mylogin
  .\packaging\release.ps1 publish 0.2.0 -Notes "Обновление из окна программы"
  .\packaging\release.ps1 publish 0.3.0 -Notes "Проба" -Channel beta
  .\packaging\release.ps1 prune -Keep 5
  .\packaging\release.ps1 bases-init
#>
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet("init", "publish", "refresh", "prune", "bases-init")][string]$Command,
    [Parameter(Position = 1)][string]$Version,
    [string]$Owner,
    [string]$Notes = "",
    [ValidateSet("stable", "beta")][string]$Channel = "stable",
    [string]$MinVersion,
    [int]$Keep = 5,
    [switch]$NoBuild,
    [string]$Python = "$env:USERPROFILE\.venvs\antivirus\Scripts\python.exe"
)
$a = @((Join-Path $PSScriptRoot "release.py"), $Command)
switch ($Command) {
    "init"    { if (-not $Owner) { throw "укажите -Owner <логин GitHub>" }; $a += @("--owner", $Owner) }
    "publish" {
        if (-not $Version) { throw "укажите версию: publish 0.2.0 -Notes ""...""" }
        $a += @($Version, "--notes", $Notes, "--channel", $Channel)
        if ($MinVersion) { $a += @("--min-version", $MinVersion) }
        if ($NoBuild) { $a += "--no-build" }
    }
    "prune"   { $a += @("--keep", $Keep) }
}
& $Python @a
exit $LASTEXITCODE
