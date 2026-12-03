@echo off
rem Launch the DVD installer as guest administrator.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit -NoProfile -ExecutionPolicy Bypass -File %~dp0Install.ps1'"
