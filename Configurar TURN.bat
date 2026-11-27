@echo off
rem JoBi Share - configura o TURN da Cloudflare (reserva quando a conexao direta falha).
chcp 65001 >nul
cd /d "%~dp0"
call "%~dp0scripts\setup.bat" || goto :fail
".venv\Scripts\python.exe" scripts\configurar_turn.py
pause
goto :eof

:fail
echo.
echo  Nao foi possivel preparar o ambiente. Veja a mensagem acima.
pause
