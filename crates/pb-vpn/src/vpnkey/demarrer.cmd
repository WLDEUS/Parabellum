@echo off
rem Cle VPN Parabellum : partage la connexion Internet de cet ordinateur avec le proprietaire de la cle.
rem Parabellum VPN key: shares this computer's Internet connection with the owner of the key.
setlocal EnableExtensions DisableDelayedExpansion
title Cle VPN Parabellum / Parabellum VPN key
rem Dossiers laisses par une fenetre fermee ; celui d'une fenetre encore ouverte ne peut pas etre renomme.
rem Leftovers of a closed window; the folder of a window still open cannot be renamed, so it is kept.
for /d %%D in ("%LOCALAPPDATA%\Temp\cle-vpn-*") do ren "%%D" "%%~nxD-old" 2>nul && rmdir /s /q "%%D-old"
set "DATA=%~dp0donnees"
set "SSH=%SystemRoot%\System32\OpenSSH\ssh.exe"
if not exist "%SSH%" (
  echo OpenSSH est absent : Parametres, Fonctionnalites facultatives, Client OpenSSH.
  echo OpenSSH is missing: Settings, Optional features, OpenSSH Client.
  pause
  exit /b 1
)
echo.
echo   CLE VPN PARABELLUM / PARABELLUM VPN KEY
echo.
echo   Si vous continuez, le proprietaire de cette cle naviguera sur Internet a travers
echo   cet ordinateur : ses visites apparaitront comme venant de votre connexion. Il
echo   pourra aussi joindre les appareils de votre reseau local, et les services de cet
echo   ordinateur, meme ceux qui n'ecoutent que sur localhost.
echo   N'acceptez que si vous le connaissez et si cet ordinateur est a vous.
echo.
echo   If you continue, the owner of this key will browse the Internet through this
echo   computer: their visits will appear to come from your connection. They will also
echo   be able to reach devices on your local network, and the services of this
echo   computer, even those listening only on localhost.
echo   Accept only if you know them and this computer is yours.
echo.
echo   Pour arreter : fermer cette fenetre. / To stop: close this window.
echo   Retirer la cle ne suffit pas sous Windows. / Removing the key is not enough on Windows.
echo.
set "ANSWER="
set /p "ANSWER=  Tapez oui pour demarrer / type yes to start: "
if /i "%ANSWER%"=="oui" goto start
if /i "%ANSWER%"=="yes" goto start
echo   Rien n'a ete demarre. / Nothing was started.
pause
exit /b 0

:start
set "WORK=%LOCALAPPDATA%\Temp\cle-vpn-%RANDOM%%RANDOM%"
mkdir "%WORK%" || exit /b 1
copy /y "%DATA%\cle" "%WORK%\cle" >nul || goto stop
copy /y "%DATA%\hote" "%WORK%\hote" >nul || goto stop
cd /d "%WORK%"
rem 1 : cle a usage unique, plus aucun essai apres une connexion reussie. / one-time key, no retry after it.
set "ONCE=@UNE_FOIS@"
set "LOG=-o LogLevel=ERROR"
if "%ONCE%"=="1" set "LOG=-E ssh.log -o LogLevel=VERBOSE"
echo   Le code de la cle est demande a chaque connexion. / The passphrase is asked at each connection.

:loop
for %%T in (@ADRESSES@) do for /f "tokens=1,2 delims=@" %%A in ("%%T") do (
  if exist "%DATA%\cle" "%SSH%" -N -T -F none -i cle -o IdentitiesOnly=yes -o IdentityAgent=none -o PreferredAuthentications=publickey -o UserKnownHostsFile=hote -o GlobalKnownHostsFile=hote -o HostKeyAlias=parabellum -o StrictHostKeyChecking=yes -o CheckHostIP=no -o UpdateHostKeys=no -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes %LOG% -R 127.0.0.1:@PORT_PROXY@ -p %%B -l @COMPTE@ %%A
  if "%ONCE%"=="1" if exist ssh.log (
    "%SystemRoot%\System32\findstr.exe" /b /c:"Authenticated to " ssh.log >nul && goto used
    type ssh.log
    del ssh.log
  )
)
if not exist "%DATA%\cle" goto stop
echo   Connexion terminee, nouvel essai dans 5 secondes. / Connection ended, trying again in 5 seconds.
timeout /t 5 /nobreak >nul
goto loop

:used
echo   Cle a usage unique : elle a servi. Demandez-en une autre pour recommencer.
echo   One-time key: it has been used. Ask for another one to start again.

:stop
cd /d "%SystemRoot%"
rmdir /s /q "%WORK%"
echo   Partage arrete. / Sharing stopped.
pause
exit /b 0
