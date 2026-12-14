; CryptoLab Windows installer (NSIS 3).
; Copyright (C) 2026 KoolHippo LLC and CryptoLab contributors. GPL-3.0-or-later.
;
; One-click, per-user install: no administrator password and no questions. Opening it installs CryptoLab to
;   %LOCALAPPDATA%\Programs\KoolHippoApps\CryptoLab\
; adds CryptoLab to the Start menu and the desktop, registers an uninstaller in Settings > Apps, and
; offers to open CryptoLab when it finishes. Updating = running a newer installer; it closes a running
; CryptoLab politely first (so your work is saved) and keeps your saved work.
;
; NSIS runs on Windows, macOS and Linux, so the installer can be built anywhere:
;   makensis -DVERSION=0.4.1 -DSOURCE_EXE=path/to/cryptolab-app.exe -DOUTFILE=dist/CryptoLab-Setup.exe \
;            packaging/windows/CryptoLab.nsi

Unicode true
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef SOURCE_EXE
  !define SOURCE_EXE "..\..\target\release\cryptolab-app.exe"
!endif
!ifndef OUTFILE
  !define OUTFILE "..\..\dist\CryptoLab-Setup.exe"
!endif

!define APP "CryptoLab"
!define PUBLISHER "KoolHippo LLC"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\KoolHippo.CryptoLab"

Name "${APP}"
OutFile "${OUTFILE}"
; Per-user install: no UAC prompt, works on locked-down school and work PCs.
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\KoolHippoApps\${APP}"
BrandingText "${APP} ${VERSION} · ${PUBLISHER}"
ShowInstDetails nevershow
ShowUninstDetails nevershow

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP}"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP} Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (C) 2026 KoolHippo LLC and CryptoLab contributors"

!include "MUI2.nsh"
!define MUI_ICON "..\..\crates\cryptolab-app\assets\icon.ico"
!define MUI_UNICON "..\..\crates\cryptolab-app\assets\icon.ico"
!define MUI_FINISHPAGE_TITLE "CryptoLab is ready"
!define MUI_FINISHPAGE_TEXT "CryptoLab is installed. You'll find it in the Start menu and on your desktop."
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP}.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Open CryptoLab now"

; Opening the installer starts installing right away: no welcome, licence or folder pages.
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; Ask a running CryptoLab to close (like clicking its X, so it saves your work), then wait a moment.
!macro CloseRunningApp
  nsExec::Exec 'taskkill /IM "${APP}.exe"'
  Pop $0
  StrCmp $0 "0" 0 +2
    Sleep 2000
!macroend

Section "Install"
  SetShellVarContext current
  !insertmacro CloseRunningApp
  SetOutPath "$INSTDIR"
  SetOverwrite on
  File "/oname=${APP}.exe" "${SOURCE_EXE}"
  File "/oname=LICENSE.txt" "..\..\LICENSE"
  File "/oname=COPYRIGHT.txt" "..\..\COPYRIGHT"
  WriteUninstaller "$INSTDIR\Uninstall ${APP}.exe"

  CreateShortcut "$SMPROGRAMS\${APP}.lnk" "$INSTDIR\${APP}.exe" "" "$INSTDIR\${APP}.exe" 0 SW_SHOWNORMAL "" "Learn, design and attack cryptography"
  CreateShortcut "$DESKTOP\${APP}.lnk" "$INSTDIR\${APP}.exe" "" "$INSTDIR\${APP}.exe" 0

  ; Settings > Apps entry (per user).
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP}.exe"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "URLInfoAbout" "https://cybergorisrepo-cmyk.github.io/cryptolab/"
  WriteRegStr HKCU "${UNINST_KEY}" "HelpLink" "https://github.com/cybergorisrepo-cmyk/cryptolab/blob/main/SUPPORT.md"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall ${APP}.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall ${APP}.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

; Uninstalling removes the program and its shortcuts only. Saved work and the log in
; %APPDATA%\CryptoLab are left alone, so reinstalling brings everything back.
Section "Uninstall"
  SetShellVarContext current
  !insertmacro CloseRunningApp
  Delete "$SMPROGRAMS\${APP}.lnk"
  Delete "$DESKTOP\${APP}.lnk"
  Delete "$INSTDIR\${APP}.exe"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\COPYRIGHT.txt"
  Delete "$INSTDIR\Uninstall ${APP}.exe"
  RMDir "$INSTDIR"
  RMDir "$INSTDIR\.."
  DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd
