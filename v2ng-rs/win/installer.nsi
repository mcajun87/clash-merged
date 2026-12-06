; v2ng-win 安装包脚本（NSIS 3 / MUI2）
; 依赖：makensis installer.nsi，需要在高版本 windows runner 上跑
; 输入目录：dist\v2ng-win（exe + xray.exe + geoip.dat + geosite.dat + sub.txt + README.txt）

Unicode true
SetCompressor /SOLID lzma

!define APP_NAME "v2ng-win"
!define APP_VER "0.1.0"
!define APP_PUBLISHER "mcajun87"
!define APP_EXE "v2ng-win.exe"
!define APP_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\v2ng-win"

Name "${APP_NAME} ${APP_VER}"
OutFile "v2ng-win_${APP_VER}_x64-setup.exe"
InstallDir "$PROGRAMFILES64\${APP_NAME}"
InstallDirRegKey HKLM "Software\${APP_NAME}" "InstallDir"
RequestExecutionLevel admin

!include "MUI2.nsh"
!include "FileFunc.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "${NSISDIR}\Contrib\Graphics\Icons\modern-install.ico"
!define MUI_UNICON "${NSISDIR}\Contrib\Graphics\Icons\modern-uninstall.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即启动 v2ng-win"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section "主程序" SecMain
  SetOutPath "$INSTDIR"
  File "dist\v2ng-win\${APP_EXE}"
  File "dist\v2ng-win\xray.exe"
  File "dist\v2ng-win\geoip.dat"
  File "dist\v2ng-win\geosite.dat"
  File "dist\v2ng-win\README.txt"

  ; 首次安装放一份初始订阅；已有则保留用户自己的
  IfFileExists "$INSTDIR\sub.txt" +2 0
  File "dist\v2ng-win\sub.txt"

  WriteRegStr HKLM "Software\${APP_NAME}" "InstallDir" "$INSTDIR"

  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegStr HKLM "${APP_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${APP_KEY}" "DisplayVersion" "${APP_VER}"
  WriteRegStr HKLM "${APP_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${APP_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
  WriteRegStr HKLM "${APP_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${APP_KEY}" "UninstallString" "$\"$INSTDIR\Uninstall.exe$\""
  WriteRegStr HKLM "${APP_KEY}" "QuietUninstallString" "$\"$INSTDIR\Uninstall.exe$\" /S"
  WriteRegDWORD HKLM "${APP_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${APP_KEY}" "NoRepair" 1
  WriteRegDWORD HKLM "${APP_KEY}" "EstimatedSize" $0
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\xray.exe"
  Delete "$INSTDIR\geoip.dat"
  Delete "$INSTDIR\geosite.dat"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$INSTDIR\xray.json"
  Delete "$INSTDIR\core.log"
  Delete "$INSTDIR\theme.txt"

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$DESKTOP\${APP_NAME}.lnk"

  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${APP_KEY}"
  DeleteRegKey HKLM "Software\${APP_NAME}"
SectionEnd
