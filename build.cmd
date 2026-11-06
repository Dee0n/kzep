@echo off
chcp 65001 >nul
rem Сборка kzep.exe компилятором из .NET Framework 4.x, Visual Studio не нужна.
rem Перед сборкой положите рядом Interop.KalkanCryptCOMLib.dll из SDK НУЦ РК (см. README).
rem Иконка и знак в шапке окна необязательны: kzep.ico и logo_white.png подключаются, если лежат рядом.
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" (echo Не найден %CSC%, нужен .NET Framework 4.x & exit /b 1)
if not exist Interop.KalkanCryptCOMLib.dll (echo Нет Interop.KalkanCryptCOMLib.dll, см. README, раздел SDK & exit /b 1)
set OPT=-nologo -platform:x64 -target:winexe -win32manifest:kzep.manifest -r:System.Security.dll -r:System.Windows.Forms.dll -r:System.Drawing.dll -r:Interop.KalkanCryptCOMLib.dll
if exist kzep.ico set OPT=%OPT% -win32icon:kzep.ico -resource:kzep.ico,kzep.ico
if exist logo_white.png set OPT=%OPT% -resource:logo_white.png,logo_white.png
"%CSC%" %OPT% -out:kzep.exe kzep.cs kzep_ui.cs kzep_com.cs AssemblyInfo.cs || exit /b 1
echo Собран kzep.exe
