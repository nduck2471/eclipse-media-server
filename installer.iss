; =====================================================================
; Eclipse Media Server - Commercial Windows Setup Script (Inno Setup 6)
; Supports interactive wizard install AND silent In-App Auto-Update!
; =====================================================================

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

#define MyAppName "Eclipse Media Server"
#define MyAppPublisher "Eclipse Media Server"
#define MyAppURL "https://github.com/nduck2471/eclipse-media-server-releases"
#define MyAppExeName "EclipseMediaServer.exe"

[Setup]
AppId={{8E4A9D2C-5F31-4B8E-9A17-ECLIPSE2026MS}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\EclipseMediaServer
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
; Cài vào %LOCALAPPDATA%\Programs\EclipseMediaServer để không đòi UAC và tự động nâng cấp mượt mà
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=dist
OutputBaseFilename=EclipseMediaServer-Setup-v{#MyAppVersion}
SetupIconFile=static\icons\eclipse_app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
WizardStyle=modern
Compression=lzma2/ultra64
LZMAUseSeparateProcess=yes
SolidCompression=yes
CloseApplications=force
CloseApplicationsFilter=*.exe,*.dll
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[InstallDelete]
; Dọn sạch runtime Python cũ (v1.x) khi nâng cấp lên Rust Edition, bảo toàn 100% file .env, EclipseData & icons
Type: filesandordirs; Name: "{app}\_internal"
Type: files; Name: "{app}\*.pyd"
Type: files; Name: "{app}\python*.dll"
Type: files; Name: "{app}\base_library.zip"

[Files]
Source: "dist\EclipseMediaServer\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; Khi người dùng cài thủ công bằng giao diện Setup Wizard: hiện checkbox mở ứng dụng
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
; Khi nâng cấp tự động ngầm từ trong App (/VERYSILENT /AUTORELAUNCH=1): tự bật lại bản mới ngay sau khi chép xong!
Filename: "{app}\{#MyAppExeName}"; Flags: nowait; Check: ShouldAutoRelaunch

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden; RunOnceId: "StopEclipseApp"
Filename: "taskkill.exe"; Parameters: "/F /IM cloudflared.exe"; Flags: runhidden; RunOnceId: "StopEclipseTunnel"

[Code]
function ShouldAutoRelaunch: Boolean;
begin
  Result := ExpandConstant('{param:AUTORELAUNCH|0}') = '1';
end;
