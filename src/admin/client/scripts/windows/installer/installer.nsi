; Устанавливает автономный клиент в профиль текущего пользователя.
Unicode true
RequestExecutionLevel user
!include "MUI2.nsh"
!include "x64.nsh"
!define PRODUCT "Finance AI Admin"
!define REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\FinancialAIAdmin"
!cd "..\..\.."
!define MUI_ICON "frontend\wpf\icon.ico"
!define MUI_UNICON "frontend\wpf\icon.ico"
Name "${PRODUCT}"
OutFile "backend\dist\FinancialAdmin-Setup-x64.exe"
InstallDir "$LOCALAPPDATA\Programs\FinancialAIAdmin"
InstallDirRegKey HKCU "${REGKEY}" "InstallLocation"
; Суммарный размер распакованных компонентов может превышать 2 ГиБ.
SetCompressor zlib
VIProductVersion "0.2.0.0"
VIAddVersionKey "ProductName" "${PRODUCT}"
VIAddVersionKey "FileDescription" "Finance AI Admin Setup"
VIAddVersionKey "FileVersion" "0.2.0"
VIAddVersionKey "LegalCopyright" "Finance AI Agent"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\FinancialAdmin.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"
!insertmacro MUI_LANGUAGE "English"

; Проверяет разрядность перед распаковкой.
Function .onInit
    ${IfNot} ${RunningX64}
        MessageBox MB_ICONSTOP "Windows x64 required"
        Abort
    ${EndIf}
FunctionEnd

LangString CloseClient ${LANG_RUSSIAN} "Закрой Finance AI Admin и повтори попытку."
LangString CloseClient ${LANG_ENGLISH} "Close Finance AI Admin and try again."

; Проверяет доступность целевого исполняемого файла до изменения установки.
!macro CheckClosed EXE
    ${If} ${FileExists} "$INSTDIR\${EXE}"
        StrCpy $0 "$INSTDIR\${EXE}"
        System::Call 'kernel32::CreateFileW(w r0, i 0x40000000, i 0, p 0, i 3, i 0, p 0) p.r1'
        ${If} $1 == -1
            MessageBox MB_ICONSTOP "$(CloseClient)" /SD IDOK
            SetErrorLevel 1
            Abort
        ${EndIf}
        System::Call 'kernel32::CloseHandle(p r1)'
    ${EndIf}
!macroend

Section
    !insertmacro CheckClosed "FinancialAdmin.exe"
    !insertmacro CheckClosed "admin-backend.exe"
    !insertmacro CheckClosed "backend\FinancialAdmin.exe"
    !insertmacro CheckClosed "backend\processor\runtime\python.exe"
    !insertmacro CheckClosed "backend\processor\poi\runtime\bin\java.exe"
    SetOutPath "$INSTDIR"
    File "backend\dist\client\FinancialAdmin.exe"
    SetOutPath "$INSTDIR\backend"
    File /oname=FinancialAdmin.exe "backend\dist\admin-backend.exe"
    ClearErrors
    RMDir /r "$INSTDIR\backend\processor"
    SetOutPath "$INSTDIR\backend\processor"
    File /r "backend\dist\processor\*"
    ${If} ${Errors}
        MessageBox MB_ICONSTOP "$(CloseClient)" /SD IDOK
        SetErrorLevel 1
        Abort
    ${EndIf}
    SetOutPath "$INSTDIR"
    Delete "$INSTDIR\admin-backend.exe"
    WriteUninstaller "$INSTDIR\UninstallFinancialAdmin.exe"
    CreateShortcut "$SMPROGRAMS\${PRODUCT}.lnk" "$INSTDIR\FinancialAdmin.exe"
    WriteRegStr HKCU "${REGKEY}" "DisplayName" "${PRODUCT}"
    WriteRegStr HKCU "${REGKEY}" "DisplayVersion" "0.2.0"
    WriteRegStr HKCU "${REGKEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${REGKEY}" "DisplayIcon" "$INSTDIR\FinancialAdmin.exe"
    WriteRegStr HKCU "${REGKEY}" "UninstallString" '"$INSTDIR\UninstallFinancialAdmin.exe"'
    WriteRegDWORD HKCU "${REGKEY}" "NoModify" 1
    WriteRegDWORD HKCU "${REGKEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
    !insertmacro CheckClosed "FinancialAdmin.exe"
    !insertmacro CheckClosed "admin-backend.exe"
    !insertmacro CheckClosed "backend\FinancialAdmin.exe"
    !insertmacro CheckClosed "backend\processor\runtime\python.exe"
    !insertmacro CheckClosed "backend\processor\poi\runtime\bin\java.exe"
    ClearErrors
    Delete "$INSTDIR\FinancialAdmin.exe"
    Delete "$INSTDIR\admin-backend.exe"
    Delete "$INSTDIR\backend\FinancialAdmin.exe"
    RMDir /r "$INSTDIR\backend\processor"
    RMDir "$INSTDIR\backend"
    ${If} ${Errors}
        MessageBox MB_ICONSTOP "$(CloseClient)" /SD IDOK
        SetErrorLevel 1
        Abort
    ${EndIf}
    Delete "$INSTDIR\UninstallFinancialAdmin.exe"
    Delete "$SMPROGRAMS\${PRODUCT}.lnk"
    DeleteRegKey HKCU "${REGKEY}"
    RMDir "$INSTDIR"
SectionEnd
