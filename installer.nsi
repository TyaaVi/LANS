Unicode True
!include "nsDialogs.nsh"
!include "WinMessages.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !define VERSION "1.0.0"
!endif
!ifndef STAGE
  !define STAGE "dist\LANS-${VERSION}-win64"
!endif
!ifndef OUTFILE
  !define OUTFILE "dist\LANS-Setup-${VERSION}.exe"
!endif

Name "LANS"
Caption "LANS"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\LANS"
RequestExecutionLevel admin
BrandingText " "
ShowInstDetails nevershow
AutoCloseWindow true

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "LANS"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "LANS installer"
VIAddVersionKey "FileVersion" "${VERSION}.0"
VIAddVersionKey "LegalCopyright" "LANS"

ReserveFile "docs\mockups\installer-logo.bmp"

Page custom InstallerPageCreate
UninstPage uninstConfirm
UninstPage instfiles

Var Dialog
Var TitleBg
Var LogoCtrl
Var BrandA
Var BrandS
Var BtnMin
Var BtnClose
Var WordA
Var WordS
Var LblStatus
Var BarTrack
Var BarFill
Var LblStep
Var LblPercent
Var FooterLine
Var LblUac
Var LblCancel
Var FTitle
Var FWord
Var FStatus
Var FMeta
Var FSmall
Var FSmallBold
Var Step
Var Installing
Var LangEn

!macro SET_LOCALIZED hwnd ru en
  ${If} $LangEn == 0
    ${NSD_SetText} ${hwnd} "${ru}"
  ${Else}
    ${NSD_SetText} ${hwnd} "${en}"
  ${EndIf}
!macroend

!macro SET_STATUS ru en
  ${If} $LangEn == 0
    ${NSD_SetText} $LblStatus "${ru}"
  ${Else}
    ${NSD_SetText} $LblStatus "${en}"
  ${EndIf}
!macroend

!macro SET_STEP ru en
  ${If} $LangEn == 0
    ${NSD_SetText} $LblStep "${ru}"
  ${Else}
    ${NSD_SetText} $LblStep "${en}"
  ${EndIf}
!macroend

; ---------------------------------------------------------------------------
; Install actions (shared by the custom UI and silent /S installs)

Function PrepareInstall
  ; Stop the privileged helper service, then close any running LANS GUI/helper
  ; so binaries can be replaced.
  ReadRegStr $2 HKLM "SYSTEM\CurrentControlSet\Services\LANSHelper" "ImagePath"
  StrCmp $2 "" lans_helper_stop_done
    nsExec::ExecToLog 'sc stop LANSHelper'
  lans_helper_stop_done:
  nsExec::ExecToLog 'taskkill /F /IM LANS.exe /T'
  ; Stop a running LANS server service before replacing binaries.
  ReadRegStr $2 HKLM "SYSTEM\CurrentControlSet\Services\LANSServer" "ImagePath"
  StrCmp $2 "" svc_stop_lans_done
    nsExec::ExecToLog 'net stop LANSServer'
  svc_stop_lans_done:
FunctionEnd

Function ExclusionInstall
  ; Unsigned release binaries can be flagged heuristically by Windows
  ; Defender; whitelist the install directory and helper executable.
  nsExec::ExecToLog `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Add-MpPreference -ExclusionPath '$INSTDIR' -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionProcess '$INSTDIR\LANS.exe' -ErrorAction SilentlyContinue"`
FunctionEnd

Function CopyInstallFiles
  SetOutPath "$INSTDIR"
  File /r "${STAGE}\*.*"
FunctionEnd

Function InstallTapDriver
  ; Install/restore the bundled TAP-Windows6 driver if the service is missing
  ; or its driver binary was removed while the service key remained.
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Services\tap0901" "ImagePath"
  StrCmp $0 "" tap_install
  ${IfNot} ${FileExists} "$SYSDIR\drivers\tap0901.sys"
    Goto tap_install
  ${EndIf}
  Goto driver_done
  tap_install:
    nsExec::ExecToLog '"$INSTDIR\third_party\tap-windows6\amd64\devcon.exe" install "$INSTDIR\third_party\tap-windows6\amd64\OemVista.inf" tap0901'
    Pop $1
    StrCmp $1 "0" driver_done
      ${If} $LangEn == 0
        MessageBox MB_ICONEXCLAMATION "Не удалось установить драйвер TAP-Windows6 (код $1).$\r$\nУстановите его вручную из папки third_party\tap-windows6\amd64 и перезапустите установщик."
      ${Else}
        MessageBox MB_ICONEXCLAMATION "Failed to install the TAP-Windows6 driver (code $1).$\r$\nInstall it manually from third_party\tap-windows6\amd64 and run the installer again."
      ${EndIf}
  driver_done:
FunctionEnd

Function CleanupOldNetworkProfiles
  ; One-time cleanup during install/update: remove stale Windows network
  ; profiles left by older LANS TAP adapters (LANS, LANS N, GameLAN*).
  ; The worker keeps a stable MAC afterwards, so only the single LANS profile remains.
  nsExec::ExecToLog 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand JABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAnAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAJwAKACQAcgBvAG8AdAAgAD0AIAAnAEgASwBMAE0AOgBcAFMATwBGAFQAVwBBAFIARQBcAE0AaQBjAHIAbwBzAG8AZgB0AFwAVwBpAG4AZABvAHcAcwAgAE4AVABcAEMAdQByAHIAZQBuAHQAVgBlAHIAcwBpAG8AbgBcAE4AZQB0AHcAbwByAGsATABpAHMAdAAnAAoAJABwAGEAdAB0AGUAcgBuACAAPQAgACcAXgAoAD8AOgBMAEEATgBTAHwARwBhAG0AZQBMAEEATgB8AEcAYQBtAGUATABBAE4ALQBHAHUAZQBzAHQAKQAoAD8AOgAgAFwAZAArACkAPwAkACcACgAkAHIAZQBtAG8AdgBlACAAPQAgAEAAKAApAAoAZgBvAHIAZQBhAGMAaAAgACgAJABwACAAaQBuACAAQAAoAEcAZQB0AC0AQwBoAGkAbABkAEkAdABlAG0AIAAtAEwAaQB0AGUAcgBhAGwAUABhAHQAaAAgACIAJAByAG8AbwB0AFwAUAByAG8AZgBpAGwAZQBzACIAKQApACAAewAKACAAIAAkAG4AYQBtAGUAIAA9ACAAKABHAGUAdAAtAEkAdABlAG0AUAByAG8AcABlAHIAdAB5ACAALQBMAGkAdABlAHIAYQBsAFAAYQB0AGgAIAAkAHAALgBQAFMAUABhAHQAaAApAC4AUAByAG8AZgBpAGwAZQBOAGEAbQBlAAoAIAAgAGkAZgAgACgAJABuAGEAbQBlACAALQBhAG4AZAAgACgAJABuAGEAbQBlACAALQBtAGEAdABjAGgAIAAkAHAAYQB0AHQAZQByAG4AKQApACAAewAgACQAcgBlAG0AbwB2AGUAIAArAD0AIAAkAHAALgBQAFMAQwBoAGkAbABkAE4AYQBtAGUAIAB9AAoAfQAKAGkAZgAgACgAJAByAGUAbQBvAHYAZQAuAEMAbwB1AG4AdAAgAC0AZwB0ACAAMAApACAAewAKACAAIABmAG8AcgBlAGEAYwBoACAAKAAkAGsAaQBuAGQAIABpAG4AIABAACgAJwBNAGEAbgBhAGcAZQBkACcALAAnAFUAbgBtAGEAbgBhAGcAZQBkACcAKQApACAAewAKACAAIAAgACAAJABzAGkAZwBSAG8AbwB0ACAAPQAgACIAJAByAG8AbwB0AFwAUwBpAGcAbgBhAHQAdQByAGUAcwBcACQAawBpAG4AZAAiAAoAIAAgACAAIABmAG8AcgBlAGEAYwBoACAAKAAkAHMAaQBnACAAaQBuACAAQAAoAEcAZQB0AC0AQwBoAGkAbABkAEkAdABlAG0AIAAtAEwAaQB0AGUAcgBhAGwAUABhAHQAaAAgACQAcwBpAGcAUgBvAG8AdAApACkAIAB7AAoAIAAgACAAIAAgACAAJABnAHUAaQBkACAAPQAgACgARwBlAHQALQBJAHQAZQBtAFAAcgBvAHAAZQByAHQAeQAgAC0ATABpAHQAZQByAGEAbABQAGEAdABoACAAJABzAGkAZwAuAFAAUwBQAGEAdABoACkALgBQAHIAbwBmAGkAbABlAEcAdQBpAGQACgAgACAAIAAgACAAIABpAGYAIAAoACQAZwB1AGkAZAAgAC0AYQBuAGQAIAAoACQAcgBlAG0AbwB2AGUAIAAtAGMAbwBuAHQAYQBpAG4AcwAgACQAZwB1AGkAZAApACkAIAB7AAoAIAAgACAAIAAgACAAIAAgAFIAZQBtAG8AdgBlAC0ASQB0AGUAbQAgAC0ATABpAHQAZQByAGEAbABQAGEAdABoACAAJABzAGkAZwAuAFAAUwBQAGEAdABoACAALQBSAGUAYwB1AHIAcwBlACAALQBGAG8AcgBjAGUACgAgACAAIAAgACAAIAB9AAoAIAAgACAAIAB9AAoAIAAgAH0ACgAgACAAZgBvAHIAZQBhAGMAaAAgACgAJABnAHUAaQBkACAAaQBuACAAJAByAGUAbQBvAHYAZQApACAAewAKACAAIAAgACAAUgBlAG0AbwB2AGUALQBJAHQAZQBtACAALQBMAGkAdABlAHIAYQBsAFAAYQB0AGgAIAAiACQAcgBvAG8AdABcAFAAcgBvAGYAaQBsAGUAcwBcACQAZwB1AGkAZAAiACAALQBSAGUAYwB1AHIAcwBlACAALQBGAG8AcgBjAGUACgAgACAAfQAKAH0A'
FunctionEnd

Function ConfigureHelperService
  ; Install or update the privileged helper service.
  ReadRegStr $2 HKLM "SYSTEM\CurrentControlSet\Services\LANSHelper" "ImagePath"
  StrCmp $2 "" lans_helper_create
    nsExec::ExecToLog `sc config LANSHelper binPath= "\"$INSTDIR\LANS.exe\" --service" start= auto DisplayName= "LANS Helper"`
    Goto lans_helper_start
  lans_helper_create:
    nsExec::ExecToLog `sc create LANSHelper binPath= "\"$INSTDIR\LANS.exe\" --service" start= auto DisplayName= "LANS Helper"`
  lans_helper_start:
    nsExec::ExecToLog 'sc description LANSHelper "LANS privileged helper: TAP adapter, firewall rules and virtual LAN session"'
    nsExec::ExecToLog 'sc start LANSHelper'
FunctionEnd

Function CreateShortcutsAndRegistry
  CreateDirectory "$SMPROGRAMS\LANS"
  CreateShortcut "$SMPROGRAMS\LANS\LANS.lnk" "$INSTDIR\LANS.exe"
  CreateShortcut "$SMPROGRAMS\LANS\README.lnk" "$INSTDIR\README.md"
  CreateShortcut "$SMPROGRAMS\LANS\Uninstall.lnk" "$INSTDIR\uninstall.exe"
  ; Remove the old CLI shortcut from previous builds.
  Delete "$SMPROGRAMS\LANS\LANS CLI (cmd).lnk"
  CreateShortcut "$DESKTOP\LANS.lnk" "$INSTDIR\LANS.exe"

  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "DisplayName" "LANS ${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "Publisher" "LANS"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "DisplayIcon" "$INSTDIR\LANS.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS" "NoRepair" 1

  ; If the LANS server service was installed before this update, start it again.
  ReadRegStr $2 HKLM "SYSTEM\CurrentControlSet\Services\LANSServer" "ImagePath"
  StrCmp $2 "" svc_start_done
    nsExec::ExecToLog 'net start LANSServer'
  svc_start_done:
FunctionEnd

; The installer itself is elevated. Launching the GUI directly from it would
; inherit the admin token, and Windows blocks system PrtScn for elevated
; foreground windows. Ask the (non-elevated) Explorer shell to open it instead.
Function RunLANS
  ExecShell "open" "$WINDIR\explorer.exe" '"$INSTDIR\LANS.exe"'
FunctionEnd

; Silent or unattended install (/S) runs the normal section.
Section "LANS" SecMain
  Call PrepareInstall
  Call CleanupOldNetworkProfiles
  Call ExclusionInstall
  Call CopyInstallFiles
  Call InstallTapDriver
  Call ConfigureHelperService
  Call CreateShortcutsAndRegistry
SectionEnd

; ---------------------------------------------------------------------------
; Custom one-page installer UI

Function .onInit
  ; Russian only for Russian system UI; everything else uses English.
  StrCpy $LangEn 1
  System::Call 'kernel32::GetUserDefaultUILanguage() i .r0'
  IntOp $0 $0 & 0x3ff
  StrCmp $0 25 0 lang_done
  StrCpy $LangEn 0
  lang_done:
FunctionEnd

Function .onGUIInit
  GetDlgItem $0 $HWNDPARENT 1
  ShowWindow $0 0
  EnableWindow $0 0
  GetDlgItem $0 $HWNDPARENT 2
  ShowWindow $0 0
  EnableWindow $0 0
  GetDlgItem $0 $HWNDPARENT 3
  ShowWindow $0 0
  EnableWindow $0 0
  ; Hide the built-in classic progress bar and separator line.
  GetDlgItem $0 $HWNDPARENT 1028
  ShowWindow $0 0
  GetDlgItem $0 $HWNDPARENT -1
  ShowWindow $0 0
  ; Borderless fixed popup 460x300 (matches the LANS installer mockup).
  System::Call 'user32::SetWindowLongW(p $HWNDPARENT, i -16, i 0x92020000) i .r1'
  System::Call 'user32::GetWindowLongW(p $HWNDPARENT, i -20) i .r3'
  IntOp $3 $3 | 0x00040000
  System::Call 'user32::SetWindowLongW(p $HWNDPARENT, i -20, i r3) i .r4'
  System::Call 'user32::GetSystemMetrics(i 0) i .r2'
  System::Call 'user32::GetSystemMetrics(i 1) i .r3'
  IntOp $2 $2 - 460
  IntOp $2 $2 / 2
  IntOp $3 $3 - 300
  IntOp $3 $3 / 2
  System::Call 'user32::SetWindowPos(p $HWNDPARENT, p 0, i r2, i r3, i 460, i 300, i 0x60)'
  System::Call 'dwmapi::DwmSetWindowAttribute(p $HWNDPARENT, i 20, *i 1, i 4)'
FunctionEnd

Function InstallerPageCreate
  StrCpy $Step 0
  StrCpy $Installing 0

  nsDialogs::Create 1018
  Pop $Dialog
  ${If} $Dialog == error
    Abort
  ${EndIf}
  SetCtlColors $Dialog 0xeef2f7 0x0c0f15
  System::Call 'user32::GetClientRect(p $HWNDPARENT, @r0)'
  System::Call '*$0(i, i, i .r1, i .r2)'
  System::Call 'user32::MoveWindow(p $Dialog, i 0, i 0, i r1, i r2, i 1)'
  System::Call 'gdi32::CreateRoundRectRgn(i 0, i 0, i 461, i 301, i 28, i 28) p .r3'
  System::Call 'user32::SetWindowRgn(p $HWNDPARENT, p r3, i 1)'

  CreateFont $FTitle "Segoe UI" 9 700
  CreateFont $FWord "Segoe UI" 18 700
  CreateFont $FStatus "Segoe UI" 9 400
  CreateFont $FMeta "Segoe UI" 8 400
  CreateFont $FSmall "Segoe UI" 8 400
  CreateFont $FSmallBold "Segoe UI" 8 600

  ; Titlebar
  nsDialogs::CreateControl STATIC 0x50000100 0 0 0 460 42 " "
  Pop $TitleBg
  SetCtlColors $TitleBg 0x0a0c11 0x0a0c11
  nsDialogs::CreateControl STATIC 0x50000000 0 0 42 460 1 " "
  Pop $0
  SetCtlColors $0 0x161c27 0x161c27
  nsDialogs::CreateControl STATIC 0x50000100 0 14 11 28 20 "LAN"
  Pop $BrandA
  SetCtlColors $BrandA 0x9ca9ba 0x0a0c11
  SendMessage $BrandA ${WM_SETFONT} $FTitle 1
  nsDialogs::CreateControl STATIC 0x50000100 0 37 11 20 20 "S"
  Pop $BrandS
  SetCtlColors $BrandS 0x8fa8d6 0x0a0c11
  SendMessage $BrandS ${WM_SETFONT} $FTitle 1
  nsDialogs::CreateControl STATIC 0x50000101 0 390 10 24 22 "−"
  Pop $BtnMin
  SetCtlColors $BtnMin 0x758295 0x0a0c11
  SendMessage $BtnMin ${WM_SETFONT} $FTitle 1
  nsDialogs::CreateControl STATIC 0x50000101 0 422 10 24 22 "×"
  Pop $BtnClose
  SetCtlColors $BtnClose 0x758295 0x0a0c11
  SendMessage $BtnClose ${WM_SETFONT} $FTitle 1

  ; Logo tile
  InitPluginsDir
  File /oname=$PLUGINSDIR\logo.bmp "docs\mockups\installer-logo.bmp"
  System::Call 'user32::LoadImageW(p 0, w "$PLUGINSDIR\logo.bmp", i 0, i 36, i 36, i 0x10) p .r0'
  nsDialogs::CreateControl STATIC 0x5000000E 0 36 92 36 36 ""
  Pop $LogoCtrl
  SendMessage $LogoCtrl 0x0172 0 $0

  ; Wordmark
  nsDialogs::CreateControl STATIC 0x50000000 0 84 96 50 32 "LAN"
  Pop $WordA
  SetCtlColors $WordA 0xeef2f7 0x0c0f15
  SendMessage $WordA ${WM_SETFONT} $FWord 1
  nsDialogs::CreateControl STATIC 0x50000000 0 126 96 24 32 "S"
  Pop $WordS
  SetCtlColors $WordS 0x8fa8d6 0x0c0f15
  SendMessage $WordS ${WM_SETFONT} $FWord 1

  ; Status
  nsDialogs::CreateControl STATIC 0x50000000 0 36 152 388 20 ""
  Pop $LblStatus
  !insertmacro SET_LOCALIZED $LblStatus "Установка LANS…" "Installing LANS…"
  SetCtlColors $LblStatus 0x7d899a 0x0c0f15
  SendMessage $LblStatus ${WM_SETFONT} $FStatus 1

  ; Progress bar (track + dynamic fill)
  nsDialogs::CreateControl STATIC 0x50000000 0 36 181 388 2 " "
  Pop $BarTrack
  SetCtlColors $BarTrack 0x1c2431 0x1c2431
  nsDialogs::CreateControl STATIC 0x50000000 0 36 181 1 2 " "
  Pop $BarFill
  SetCtlColors $BarFill 0x8fa8d6 0x8fa8d6

  nsDialogs::CreateControl STATIC 0x50000000 0 36 193 250 16 ""
  Pop $LblStep
  !insertmacro SET_LOCALIZED $LblStep "Подготовка…" "Preparing…"
  SetCtlColors $LblStep 0x5d6979 0x0c0f15
  SendMessage $LblStep ${WM_SETFONT} $FMeta 1
  nsDialogs::CreateControl STATIC 0x50000002 0 364 193 60 16 "0%"
  Pop $LblPercent
  SetCtlColors $LblPercent 0x8fa8d6 0x0c0f15
  SendMessage $LblPercent ${WM_SETFONT} $FMeta 1

  ; Footer
  nsDialogs::CreateControl STATIC 0x50000000 0 0 257 460 1 " "
  Pop $FooterLine
  SetCtlColors $FooterLine 0x1c2431 0x1c2431
  nsDialogs::CreateControl STATIC 0x50000000 0 36 270 330 16 ""
  Pop $LblUac
  !insertmacro SET_LOCALIZED $LblUac "Потребуется подтверждение UAC для TAP-драйвера и службы" "UAC confirmation is required for the TAP driver and service"
  SetCtlColors $LblUac 0x5d6979 0x0c0f15
  SendMessage $LblUac ${WM_SETFONT} $FSmall 1
  nsDialogs::CreateControl STATIC 0x50000102 0 364 270 60 16 ""
  Pop $LblCancel
  !insertmacro SET_LOCALIZED $LblCancel "Отмена" "Cancel"
  SetCtlColors $LblCancel 0x7d899a 0x0c0f15
  SendMessage $LblCancel ${WM_SETFONT} $FSmallBold 1

  GetFunctionAddress $0 OnDragWindow
  nsDialogs::OnClick $TitleBg $0
  nsDialogs::OnClick $BrandA $0
  nsDialogs::OnClick $BrandS $0
  GetFunctionAddress $0 OnMinimizeWindow
  nsDialogs::OnClick $BtnMin $0
  GetFunctionAddress $0 OnCancelOrClose
  nsDialogs::OnClick $BtnClose $0
  nsDialogs::OnClick $LblCancel $0

  StrCpy $R0 0
  Call UpdateProgress
  ${NSD_CreateTimer} OnInstallTimer 200
  nsDialogs::Show
FunctionEnd

Function OnDragWindow
  Pop $0
  System::Call 'user32::ReleaseCapture()'
  System::Call 'user32::SendMessageW(p $HWNDPARENT, i 0x00A1, p 2, p 0)'
FunctionEnd

Function OnMinimizeWindow
  Pop $0
  System::Call 'user32::ShowWindow(p $HWNDPARENT, i 6)'
FunctionEnd

Function OnCancelOrClose
  Pop $0
  StrCmp $Installing "1" cancel_done
  System::Call 'user32::PostMessageW(p $HWNDPARENT, i 0x0010, p 0, p 0)'
  cancel_done:
FunctionEnd

Function UpdateProgress
  ; $R0 = percent; System::Call register r1 is NSIS $1.
  IntOp $1 $R0 * 388
  IntOp $1 $1 / 100
  System::Call 'user32::MoveWindow(p $BarFill, i 36, i 181, i r1, i 2, i 1)'
  ; Repaint immediately: the next install step can block the UI thread.
  System::Call 'user32::RedrawWindow(p $BarFill, p 0, p 0, i 0x185)'
  ${NSD_SetText} $LblPercent "$R0%"
FunctionEnd

Function OnInstallTimer
  ${If} $Step >= 7
    Return
  ${EndIf}
  IntOp $Step $Step + 1
  ${If} $Step == 1
    StrCpy $Installing 1
    !insertmacro SET_STATUS "Установка LANS…" "Installing LANS…"
    !insertmacro SET_STEP "Подготовка…" "Preparing…"
    StrCpy $R0 8
    Call UpdateProgress
    Call PrepareInstall
    Call CleanupOldNetworkProfiles
    StrCpy $R0 14
    Call UpdateProgress
  ${ElseIf} $Step == 2
    !insertmacro SET_STEP "Настройка компонентов" "Configuring components"
    StrCpy $R0 18
    Call UpdateProgress
    Call ExclusionInstall
    StrCpy $R0 24
    Call UpdateProgress
  ${ElseIf} $Step == 3
    !insertmacro SET_STEP "Копирование файлов" "Copying files"
    StrCpy $R0 28
    Call UpdateProgress
    Call CopyInstallFiles
    StrCpy $R0 64
    Call UpdateProgress
  ${ElseIf} $Step == 4
    !insertmacro SET_STEP "Установка TAP-драйвера" "Installing TAP driver"
    StrCpy $R0 68
    Call UpdateProgress
    Call InstallTapDriver
    StrCpy $R0 78
    Call UpdateProgress
  ${ElseIf} $Step == 5
    !insertmacro SET_STEP "Настройка службы" "Configuring service"
    StrCpy $R0 82
    Call UpdateProgress
    Call ConfigureHelperService
    StrCpy $R0 92
    Call UpdateProgress
  ${ElseIf} $Step == 6
    !insertmacro SET_STEP "Создание ярлыков" "Creating shortcuts"
    StrCpy $R0 96
    Call UpdateProgress
    Call CreateShortcutsAndRegistry
    StrCpy $R0 100
    Call UpdateProgress
  ${ElseIf} $Step == 7
    !insertmacro SET_STATUS "Готово" "Done"
    !insertmacro SET_STEP "Установка завершена" "Installation complete"
    StrCpy $R0 100
    Call UpdateProgress
    StrCpy $Installing 0
    ${NSD_CreateTimer} OnFinishTimer 900
  ${EndIf}
FunctionEnd

Function OnFinishTimer
  Call RunLANS
  System::Call 'user32::PostMessageW(p $HWNDPARENT, i 0x0010, p 0, p 0)'
FunctionEnd

; ---------------------------------------------------------------------------
; Uninstall

Section "Uninstall"
  nsExec::ExecToLog 'taskkill /F /IM LANS.exe /T'
  ReadRegStr $2 HKLM "SYSTEM\CurrentControlSet\Services\LANSHelper" "ImagePath"
  StrCmp $2 "" lans_helper_uninstall_done
    nsExec::ExecToLog 'sc stop LANSHelper'
    nsExec::ExecToLog 'sc delete LANSHelper'
  lans_helper_uninstall_done:
  nsExec::ExecToLog 'schtasks /Delete /TN "LANS" /F'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LANS P2P (UDP)"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LANS virtual LAN (LANS)"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LANS virtual LAN (LANS-Guest)"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LANS server TCP 8080"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LANS relay UDP 40000"'
  ReadRegStr $2 HKLM "SYSTEM\CurrentControlSet\Services\LANSServer" "ImagePath"
  StrCmp $2 "" svc_uninstall_lans_done
    nsExec::ExecToLog 'net stop LANSServer'
    nsExec::ExecToLog 'sc delete LANSServer'
  svc_uninstall_lans_done:
  Delete "$SMPROGRAMS\LANS\LANS.lnk"
  Delete "$SMPROGRAMS\LANS\LANS CLI (cmd).lnk"
  Delete "$SMPROGRAMS\LANS\README.lnk"
  Delete "$SMPROGRAMS\LANS\Uninstall.lnk"
  RMDir "$SMPROGRAMS\LANS"
  Delete "$DESKTOP\LANS.lnk"
  nsExec::ExecToLog `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Remove-MpPreference -ExclusionPath '$INSTDIR' -ErrorAction SilentlyContinue; Remove-MpPreference -ExclusionProcess '$INSTDIR\LANS.exe' -ErrorAction SilentlyContinue"`
  RMDir /r "$INSTDIR"
  ; Remove settings and the saved network code.
  RMDir /r "$APPDATA\LANS"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\LANS"
SectionEnd
