@echo off
rem Lanceur de HARNAI - interface web locale (style iOS). Double-cliquez.
rem (L'ancienne fenetre Tkinter reste disponible : python -m harnai.app)
cd /d "%~dp0"
python -m harnai.webapp
if errorlevel 1 pause
