; CryptoLab Windows installer (Inno Setup 6).
; Copyright (C) 2026 KoolHippo LLC and CryptoLab contributors. GPL-3.0-or-later.
;
; One-click, per-user install: no administrator password, no questions. It copies CryptoLab.exe to
;   %LOCALAPPDATA%\Programs\KoolHippoApps\CryptoLab\
; adds CryptoLab to the Start menu and the desktop, registers an uninstaller in
; Settings > Apps, and offers to open CryptoLab when it finishes.
; Updating = running a newer installer; it replaces the program and keeps your saved work.
;
; Build (the release workflow does this):
;   iscc /DAppVersion=0.3.0 /DSourceExe=path\to\cryptolab-app.exe /DOutputDir=dist packaging\windows\CryptoLab.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\target\release\cryptolab-app.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
; Never change AppId: Windows uses it to recognise updates of the same app.
AppId={{6B0E4F1C-2D7A-4C55-9C1E-8A3F2B6D9E41}
AppName=CryptoLab
AppVersion={#AppVersion}
AppVerName=CryptoLab {#AppVersion}
AppPublisher=KoolHippo LLC
AppPublisherURL=https://cybergorisrepo-cmyk.github.io/cryptolab/
AppSupportURL=https://github.com/cybergorisrepo-cmyk/cryptolab/blob/main/SUPPORT.md
AppUpdatesURL=https://cybergorisrepo-cmyk.github.io/cryptolab/
AppCopyright=Copyright (C) 2026 KoolHippo LLC and CryptoLab contributors
VersionInfoCompany=KoolHippo LLC
VersionInfoProductName=CryptoLab
VersionInfoDescription=CryptoLab Setup
VersionInfoVersion={#AppVersion}
; Per-user install: no UAC prompt, works on locked-down school and work PCs.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=
DefaultDirName={autopf}\KoolHippoApps\CryptoLab
DefaultGroupName=KoolHippoApps
; As close to one click as Windows allows: skip the welcome, folder, Start-menu and "ready" pages.
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
WizardStyle=modern
SetupIconFile=..\..\crates\cryptolab-app\assets\icon.ico
UninstallDisplayIcon={app}\CryptoLab.exe
UninstallDisplayName=CryptoLab
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename=CryptoLab-Setup
Compression=lzma2/max
SolidCompression=yes
; If CryptoLab is open during an update, close it politely first and reopen it afterwards.
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Put a CryptoLab icon on the desktop"; GroupDescription: "Shortcuts:"

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "CryptoLab.exe"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\COPYRIGHT"; DestDir: "{app}"; DestName: "COPYRIGHT.txt"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\CryptoLab"; Filename: "{app}\CryptoLab.exe"; Comment: "Learn, design and attack cryptography"
Name: "{userdesktop}\CryptoLab"; Filename: "{app}\CryptoLab.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\CryptoLab.exe"; Description: "Open CryptoLab now"; Flags: nowait postinstall skipifsilent

; Uninstalling removes the program and its shortcuts only. Saved work and the log in
; %APPDATA%\CryptoLab are left alone, so reinstalling brings everything back.
