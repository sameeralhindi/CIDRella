@echo off
cd /d "%~dp0"
python -m pip install -q pyinstaller pystray pillow cryptography
python -m PyInstaller --noconfirm --onefile --noconsole --name CIDRella --icon favicon.ico ^
  --exclude-module numpy --exclude-module PIL._avif --exclude-module PIL.AvifImagePlugin ^
  --add-data "index.html;." --add-data "logo.png;." --add-data "logo-64.png;." --add-data "favicon.ico;." --add-data "LICENSE;." --add-data "TERMS.txt;." ^
  launcher.py
echo.
echo Built dist\CIDRella.exe
