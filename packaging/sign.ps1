<#
.SYNOPSIS
  Подписать файл сертификатом подписи кода (Authenticode, SHA-256, метка времени).

.DESCRIPTION
  Вызывают build.ps1 (avgui.exe, avscan.exe — до хэшей выпуска и до установщика) и Inno Setup (сам установщик,
  директива SignTool в setup.iss). Сертификат — из хранилища Windows «Личное» (CurrentUser\My или LocalMachine\My) по
  отпечатку; закрытый ключ может быть на токене или в облаке (KSP/CSP поставщика): signtool не нужен.
  Метка времени: подпись остаётся действительной и после окончания срока сертификата.
#>
param(
    [Parameter(Mandatory)][string]$Thumbprint,
    [Parameter(Mandatory)][string]$Path,
    [string]$TimestampServer = "http://timestamp.digicert.com"
)
$ErrorActionPreference = "Stop"
$cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My |
    Where-Object { $_.Thumbprint -eq $Thumbprint.Replace(" ", "").ToUpper() } | Select-Object -First 1
if (-not $cert) { throw "Нет сертификата $Thumbprint в хранилище «Личное» (CurrentUser\My или LocalMachine\My)" }
if (-not $cert.HasPrivateKey) { throw "У сертификата $Thumbprint нет закрытого ключа на этом компьютере (токен не вставлен?)" }
$null = Set-AuthenticodeSignature -FilePath $Path -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer
$s = Get-AuthenticodeSignature -FilePath $Path
if ($s.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw "$Path не подписан: $($s.StatusMessage)" }
if (-not $s.TimeStamperCertificate) { throw "$Path подписан без метки времени ($TimestampServer недоступен?)" }
# подпись есть, но Windows не доверяет цепочке — так бывает только с пробным самоподписанным сертификатом
if ($s.Status -ne "Valid") { Write-Warning "$Path подписан, но Windows не доверяет сертификату: $($s.StatusMessage)" }
