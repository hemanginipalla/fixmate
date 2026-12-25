@echo off
setlocal
cd /d "%~dp0"
start "FIXMATE Monitor Widget" python "%~dp0widget\fixmate_widget.py"
