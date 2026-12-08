; Установщик Algoritmi-Antivirus-Setup.exe (Inno Setup 6.5.2+). Собирает packaging\build.ps1 после папки программы.
;
; Сам setup.exe ничего не устанавливает: распаковывает собранную программу во временную папку и запускает её
; avscan.exe install. Копия в Program Files, права папок, ярлык, запись в «Приложениях» и монитор при входе — в
; avcore\install.py, как и при установке из консоли. Поэтому своего деинсталлятора нет: удаление — из «Приложений»
; (avgui --uninstall), повторный запуск setup.exe — обновление в ту же папку.

#ifndef Dist
  #error Собирайте через packaging\build.ps1: он передаёт /DDist, /DAppName, /DAppVersion и /DIcon
#endif
; картинки мастера (wizard-*.png) packaging\make_icon.py кладёт рядом со значком
#define Pics ExtractFileDir(Icon)
; С 6.4 Setup с правами администратора создаёт {tmp} сразу с DACL «пользователю — только чтение и запуск»
; (CreateTempDir, LimitCurrentUserSidAccess). В старых версиях процесс того же пользователя без повышения прав
; успел бы подменить avscan.exe или DLL в {tmp}\Antivirus до запуска с правами администратора.
#if VER < EncodeVer(6,4,0)
  #error Нужен Inno Setup 6.4 или новее: в старых временная папка установщика доступна на запись без повышения прав
#endif
#if VER < EncodeVer(6,5,2)
  #error Нужен Inno Setup 6.5.2 или новее: картинки мастера — PNG
#endif
; подпись кода (build.ps1 передаёт /DSignCert, /DSignScript и /Sbyparam=$p): Inno подписывает установщик и свои
; временные копии; команда идёт через CreateProcess, не cmd.exe, — поэтому полный путь к powershell.exe
#ifdef SignCert
  #define PowerShell GetEnv("SystemRoot") + "\System32\WindowsPowerShell\v1.0\powershell.exe"
#endif
; только для проверки без прав администратора: avscan install откажет, и видно, как setup.exe показывает ошибку
#ifndef Privileges
  #define Privileges "admin"
#endif

[Setup]
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Algoritmi
PrivilegesRequired={#Privileges}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; папку выбирает avscan install (Program Files или папка прошлой установки) — своей папки у setup.exe нет
CreateAppDir=no
Uninstallable=no
DisableProgramGroupPage=yes
WizardStyle=modern
SetupIconFile={#Icon}
WizardSmallImageFile={#Pics}\wizard-small-58.png,{#Pics}\wizard-small-116.png
WizardImageFile={#Pics}\wizard-164.png,{#Pics}\wizard-328.png
OutputBaseFilename={#StringChange(AppName, " ", "-")}-Setup
Compression=lzma2/max
SolidCompression=yes
; язык установщика — окно выбора при запуске, по умолчанию английский (первый в [Languages]); тот же язык получает
; программа: avscan install --lang (RunInstall)
ShowLanguageDialog=yes
LanguageDetectionMethod=none
; прошлый язык Inno хранит в записи деинсталлятора, а её нет (Uninstallable=no)
UsePreviousLanguage=no
; журнал в %TEMP% («Setup Log ГГГГ-ММ-ДД #NNN.txt»): время и вывод каждой попытки avscan install (RunInstall) —
; без него после «Повтор» не восстановить, что было при первой попытке
SetupLogging=yes
#ifdef SignCert
SignTool=byparam $q{#PowerShell}$q -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $q{#SignScript}$q -Thumbprint {#SignCert} -Path $f
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
en.ShortcutTask={#AppName} shortcut in the Start menu (for all users)
ru.ShortcutTask=Ярлык «{#AppName}» в меню «Пуск» (для всех пользователей)
en.DesktopTask={#AppName} shortcut on the desktop (for all users)
ru.DesktopTask=Ярлык «{#AppName}» на рабочем столе (для всех пользователей)
en.AutostartTask=Real-time monitor at Windows sign-in (tray icon)
ru.AutostartTask=Монитор в реальном времени при входе в Windows (значок в трее)
en.OpenApp=Open {#AppName}
ru.OpenApp=Открыть {#AppName}
en.NotStarted=avscan.exe did not start:
ru.NotStarted=avscan.exe не запустился:
en.Installing=Installing to %1: folder permissions, shortcuts, monitor…
ru.Installing=Установка в %1: права папок, ярлыки, монитор…
en.InstallFailed=Installation failed:
ru.InstallFailed=Установка не выполнена:
en.DataMovedAside=Installed. Note: the old data folder could not be trusted and was moved aside (history, quarantine and settings stay in it):
ru.DataMovedAside=Установлено. Обратите внимание: прежней папке данных нельзя было доверять, и она отодвинута в сторону (история, карантин и настройки остались в ней):
en.NotInstalled={#AppName} is not installed
ru.NotInstalled={#AppName} не установлен

[Tasks]
Name: "shortcut"; Description: "{cm:ShortcutTask}"
Name: "desktop"; Description: "{cm:DesktopTask}"
Name: "autostart"; Description: "{cm:AutostartTask}"

[Files]
Source: "{#Dist}\*"; DestDir: "{tmp}\Antivirus"; Flags: recursesubdirs createallsubdirs ignoreversion

[Run]
; setup.exe уже с правами администратора — окно программы откроется без второго запроса UAC.
; app — ссылка на текущую версию (версии рядом, этап 17): avgui.exe в корне папки установки нет
Filename: "{code:InstallDir}\app\avgui.exe"; Description: "{cm:OpenApp}"; \
  Flags: postinstall nowait skipifsilent runascurrentuser; Check: Installed

[Code]
const
  UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Antivirus';

var
  Done: Boolean;
  Failure: String;

function SetEnvironmentVariable(Name, Value: String): Boolean;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

{ Папка прошлой установки (её записывает avscan install), иначе Program Files\Antivirus }
function InstallDir(Param: String): String;
begin
  if not RegQueryStringValue(HKLM64, UninstallKey, 'InstallLocation', Result) or (Result = '') then
    Result := ExpandConstant('{autopf}\Antivirus');
end;

function Installed: Boolean;
begin
  Result := Done;
end;

procedure RunInstall;
var
  Params: String;
  Code: Integer;
  Output: TExecOutput;
begin
  Params := 'install --target "' + InstallDir('') + '" --lang ' + ActiveLanguage;
  if not WizardIsTaskSelected('shortcut') then
    Params := Params + ' --no-shortcut';
  if not WizardIsTaskSelected('desktop') then
    Params := Params + ' --no-desktop';
  if not WizardIsTaskSelected('autostart') then
    Params := Params + ' --no-autostart';
  Log('avscan.exe ' + Params);
  if ExecAndCaptureOutput(ExpandConstant('{tmp}\Antivirus\avscan.exe'), Params, '', SW_HIDE,
                          ewWaitUntilTerminated, Code, Output) then begin
    Done := Code = 0;
    Failure := Trim(StringJoin(#13#10, Output.StdErr) + #13#10 + StringJoin(#13#10, Output.StdOut));
  end else
    Failure := CustomMessage('NotStarted') + ' ' + SysErrorMessage(Code);
  Log('код ' + IntToStr(Code) + ': ' + Failure);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    exit;
  SetEnvironmentVariable('AV_UTF8_OUTPUT', '1');
  SetEnvironmentVariable('AV_LANG', ActiveLanguage);         { сообщения avscan install — на языке установщика }
  WizardForm.StatusLabel.Caption := FmtMessage(CustomMessage('Installing'), [InstallDir('')]);
  repeat
    RunInstall;
  { ошибка (например, программу не удалось остановить): можно устранить причину и повторить }
  until Done or (SuppressibleMsgBox(CustomMessage('InstallFailed') + #13#10#13#10 + Failure, mbError, MB_RETRYCANCEL,
                                    IDCANCEL) <> IDRETRY);
  { папку данных отодвинули (avcore.install.secure_dir) — окно покажет пустую историю: сказать почему и где старая }
  if Done and (Pos('.untrusted-', Failure) > 0) then
    SuppressibleMsgBox(CustomMessage('DataMovedAside') + #13#10#13#10 + Failure, mbInformation, MB_OK, IDOK);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and not Done then begin
    WizardForm.FinishedHeadingLabel.Caption := CustomMessage('NotInstalled');
    WizardForm.FinishedLabel.Caption := Failure;
    WizardForm.AdjustLabelHeight(WizardForm.FinishedLabel);
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if Done then
    Result := 0
  else
    Result := 9;    { 1–8 — свои коды Inno Setup (2 — отмена до установки и т. д.) }
end;
