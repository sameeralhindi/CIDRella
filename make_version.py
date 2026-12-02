"""Writes build/version.txt for PyInstaller: name, version and author show in the exe's Properties > Details.
Copyright (C) 2026 Sameer Alhindi.  SPDX-License-Identifier: GPL-3.0-or-later
"""
import os, re

v = re.search(r'^VERSION = "([\d.]+)"', open("server.py", encoding="utf-8").read(), re.M)[1]
nums = tuple(int(x) for x in v.split("."))[:4]
info = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={nums}, prodvers={nums}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
    StringStruct('CompanyName', 'Sameer Alhindi'),
    StringStruct('FileDescription', 'CIDRella IP subnet manager'),
    StringStruct('FileVersion', '{v}'),
    StringStruct('InternalName', 'CIDRella'),
    StringStruct('LegalCopyright', 'Copyright (C) 2026 Sameer Alhindi. GNU GPL v3 or later.'),
    StringStruct('OriginalFilename', 'CIDRella.exe'),
    StringStruct('ProductName', 'CIDRella'),
    StringStruct('ProductVersion', '{v}')])]),
  VarFileInfo([VarStruct('Translation', [1033, 1200])])])
"""
os.makedirs("build", exist_ok=True)
open(os.path.join("build", "version.txt"), "w", encoding="utf-8").write(info)
print("version info", v)
