; Установщик Antivirus-Setup.exe (Inno Setup 6.4+). Собирает packaging\build.ps1 после папки программы.
;
; Сам setup.exe ничего не устанавливает: распаковывает собранную программу во временную папку и запускает её
; avscan.exe install. Копия в Program Files, права папок, ярлык, запись в «Приложениях» и монитор при входе — в
; avcore\install.py, как и при установке из консоли. Поэтому своего деинсталлятора нет: удаление — из «Приложений»
; (avgui --uninstall), повторный запуск setup.exe — обновление в ту же папку.

#ifndef Dist
  #error Собирайте через packaging\build.ps1: он передаёт /DDist, /DAppVersion и /DIcon
#endif
; С 6.4 Setup с правами администратора создаёт {tmp} сразу с DACL «пользователю — только чтение и запуск»
; (CreateTempDir, LimitCurrentUserSidAccess). В старых версиях процесс того же пользователя без повышения прав
; успел бы подменить avscan.exe или DLL в {tmp}\Antivirus до запуска с правами администратора.
#if VER < EncodeVer(6,4,0)
  #error Нужен Inno Setup 6.4 или новее: в старых временная папка установщика доступна на запись без повышения прав
#endif
; только для проверки без прав администратора: avscan install откажет, и видно, как setup.exe показывает ошибку
#ifndef Privileges
  #define Privileges "admin"
#endif

[Setup]
AppName=Антивирус
AppVersion={#AppVersion}
AppPublisher=Антивирус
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
OutputBaseFilename=Antivirus-Setup
Compression=lzma2/max
SolidCompression=yes

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "shortcut"; Description: "Ярлык «Антивирус» в меню «Пуск» (для всех пользователей)"
Name: "autostart"; Description: "Монитор в реальном времени при входе в Windows (значок в трее)"

[Files]
Source: "{#Dist}\*"; DestDir: "{tmp}\Antivirus"; Flags: recursesubdirs createallsubdirs ignoreversion

[Run]
; setup.exe уже с правами администратора — окно программы откроется без второго запроса UAC
Filename: "{code:InstallDir}\avgui.exe"; Description: "Открыть Антивирус"; \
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
  Params := 'install --target "' + InstallDir('') + '"';
  if not WizardIsTaskSelected('shortcut') then
    Params := Params + ' --no-shortcut';
  if not WizardIsTaskSelected('autostart') then
    Params := Params + ' --no-autostart';
  Log('avscan.exe ' + Params);
  if ExecAndCaptureOutput(ExpandConstant('{tmp}\Antivirus\avscan.exe'), Params, '', SW_HIDE,
                          ewWaitUntilTerminated, Code, Output) then begin
    Done := Code = 0;
    Failure := Trim(StringJoin(#13#10, Output.StdErr) + #13#10 + StringJoin(#13#10, Output.StdOut));
  end else
    Failure := 'avscan.exe не запустился: ' + SysErrorMessage(Code);
  Log('код ' + IntToStr(Code) + ': ' + Failure);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    exit;
  SetEnvironmentVariable('AV_UTF8_OUTPUT', '1');
  WizardForm.StatusLabel.Caption := 'Установка в ' + InstallDir('') + ': права папок, ярлык, монитор…';
  repeat
    RunInstall;
  { «Программа сейчас работает» и другие ошибки: можно закрыть программу и повторить }
  until Done or (SuppressibleMsgBox('Установка не выполнена:' + #13#10#13#10 + Failure, mbError, MB_RETRYCANCEL,
                                    IDCANCEL) <> IDRETRY);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and not Done then begin
    WizardForm.FinishedHeadingLabel.Caption := 'Антивирус не установлен';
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
