@echo off
cd /d "%~dp0"
python -m pip install -q pyinstaller pystray pillow cryptography
python make_version.py || exit /b 1
python -m PyInstaller --noconfirm --onefile --noconsole --name CIDRella --icon favicon.ico --version-file build\version.txt ^
  --exclude-module numpy --exclude-module PIL._avif --exclude-module PIL.AvifImagePlugin ^
  --add-data "index.html;." --add-data "logo.png;." --add-data "logo-64.png;." --add-data "favicon.ico;." --add-data "LICENSE;." --add-data "TERMS.txt;." ^
  launcher.py || exit /b 1
echo.
rem Code signing: set CIDRELLA_SIGN_THUMB to your code-signing certificate's thumbprint (it must be in your Windows certificate store,
rem e.g. through the certificate provider's USB token or cloud app). Without it the exe is built unsigned.
if not defined CIDRELLA_SIGN_THUMB (
  echo Built dist\CIDRella.exe ^(not signed: CIDRELLA_SIGN_THUMB is not set^)
  exit /b 0
)
set "SIGNTOOL="
for /f "delims=" %%s in ('dir /b /s "%ProgramFiles(x86)%\Windows Kits\10\bin\*\x64\signtool.exe" 2^>nul') do set "SIGNTOOL=%%s"
if not defined SIGNTOOL (
  echo signtool.exe not found: install the Windows SDK ^(Signing Tools^) first.
  exit /b 1
)
"%SIGNTOOL%" sign /sha1 %CIDRELLA_SIGN_THUMB% /fd sha256 /tr http://timestamp.digicert.com /td sha256 /d "CIDRella" dist\CIDRella.exe || exit /b 1
"%SIGNTOOL%" verify /pa dist\CIDRella.exe || exit /b 1
echo Built and signed dist\CIDRella.exe
