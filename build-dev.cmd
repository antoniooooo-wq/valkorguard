@echo off
set PATH=C:\Valkorguard-dev\mingw_new\mingw64\bin;C:\Valkorguard-dev\rustx\Rust\bin;%PATH%
cd /d C:\Valkorguard-dev\gui-src
cargo build --release > %USERPROFILE%\Downloads\vg-build.log 2>&1
if errorlevel 1 (echo BUILD_FAIL >> %USERPROFILE%\Downloads\vg-build.log) else (echo BUILD_OK >> %USERPROFILE%\Downloads\vg-build.log)
