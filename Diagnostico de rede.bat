@echo off
rem JoBi Share - testa a rede (CGNAT, IPv6, NAT) e o servidor TURN configurado.
chcp 65001 >nul
cd /d "%~dp0"
call "%~dp0scripts\setup.bat" || goto :fail
".venv\Scripts\python.exe" server.py --check
pause
goto :eof

:fail
echo.
echo  Nao foi possivel preparar o ambiente. Veja a mensagem acima.
pause
