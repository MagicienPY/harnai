@echo off
rem Lanceur de l'application de bureau HARNAI (double-cliquez sur ce fichier).
cd /d "%~dp0"
python -m harnai.app
if errorlevel 1 pause
