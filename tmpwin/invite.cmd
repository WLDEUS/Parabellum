@echo off
rem Cle invite Parabellum : navigue dans une fenetre a part, a travers le Mac du proprietaire de la cle.
rem Parabellum guest key: browses in a separate window, through the Mac of the owner of the key.
rem Rien n'est installe, aucun reglage n'est change. / Nothing is installed, no setting is changed.
setlocal EnableExtensions DisableDelayedExpansion
if "%~1"=="--suite" goto run
if "%~1"=="--tunnel" goto tunnel
if "%~1"=="--navigateur" goto browser
title Cle invite Parabellum / Parabellum guest key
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
echo   CLE INVITE PARABELLUM / PARABELLUM GUEST KEY
echo.
echo   Si vous continuez, une fenetre de navigateur a part va s'ouvrir. Votre navigation
echo   dans cette fenetre passera par l'ordinateur du proprietaire de la cle, qui verra
echo   les sites visites. Le reste de cet ordinateur n'est pas concerne.
echo   Cette cle ne sert qu'une fois.
echo.
echo   If you continue, a separate browser window will open. Your browsing in that window
echo   will go through the computer of the owner of the key, who will see the sites you
echo   visit. Nothing else on this computer is concerned.
echo   This key works only once.
echo.
echo   Pour arreter : fermer ce navigateur, ou retirer la cle.
echo   To stop: close that browser, or remove the key.
echo   Si vous fermez plutot cette fenetre-ci, fermez aussi le navigateur.
echo   If you close this window instead, close the browser too.
echo.
set "ANSWER="
set /p "ANSWER=  Tapez oui pour demarrer / type yes to start: "
if /i "%ANSWER%"=="oui" goto start
if /i "%ANSWER%"=="yes" goto start
echo   Rien n'a ete demarre. / Nothing was started.
pause
exit /b 0

:start
set "TOKEN=cle-vpn-%RANDOM%%RANDOM%"
set "WORK=%LOCALAPPDATA%\Temp\%TOKEN%"
mkdir "%WORK%" || exit /b 1
copy /y "%DATA%\cle" "%WORK%\cle" >nul || goto stop
copy /y "%DATA%\hote" "%WORK%\hote" >nul || goto stop
rem La suite est lue depuis une copie : la cle peut etre retiree. / Runs from a copy: the key may be removed.
copy /y "%~f0" "%WORK%\lanceur.cmd" >nul || goto stop
"%WORK%\lanceur.cmd" --suite

:run
if not defined TOKEN exit /b 1
if not defined WORK exit /b 1
cd /d "%WORK%" || exit /b 1
echo   Le code de la cle est demande a chaque essai. / The passphrase is asked at each attempt.

:loop
for %%T in (@ADRESSES@) do for /f "tokens=1,2 delims=@" %%A in ("%%T") do (
  if exist "%DATA%\cle" call :try %%A %%B
  if exist connecte goto used
)
if not exist "%DATA%\cle" goto stop
echo   Pas de connexion, nouvel essai dans 5 secondes. / No connection, trying again in 5 seconds.
timeout /t 5 /nobreak >nul
goto loop

rem try HOST PORT : une connexion, suivie jusqu'a sa fin. / one connection, watched until it ends.
:try
rem Un port occupe ferait echouer la seule connexion possible. / A busy port would waste the only login.
set /a "PORT=20000 + %RANDOM% %% 12000"
"%SystemRoot%\System32\netstat.exe" -an | "%SystemRoot%\System32\findstr.exe" /c:":%PORT% " >nul && goto try
if exist fini del fini
if exist ssh.log del ssh.log
start "" /b "%ComSpec%" /d /c ""%WORK%\lanceur.cmd" --tunnel %1 %2"

:watch
rem Une attente qui ne lit pas le clavier : ssh y demande le code. / A wait that leaves the keyboard to ssh.
"%SystemRoot%\System32\ping.exe" -n 2 127.0.0.1 >nul
if exist fini goto ended
if not exist "%DATA%\cle" goto cut
if exist ferme goto closed
if exist connecte goto watch
rem ssh n'ouvre ce port qu'une fois la cle acceptee. / ssh only opens this port once the key is accepted.
"%SystemRoot%\System32\netstat.exe" -an | "%SystemRoot%\System32\findstr.exe" /r /c:"TCP  *127\.0\.0\.1:%PORT%  *0\.0\.0\.0:0" >nul || goto watch
echo 1 >connecte
echo   Connecte. / Connected.
start "" /b "%ComSpec%" /d /c ""%WORK%\lanceur.cmd" --navigateur"
goto watch

:closed
echo   Navigateur ferme. / Browser closed.
goto cut

:ended
if exist ssh.log "%SystemRoot%\System32\findstr.exe" /b /c:"Authenticated to " ssh.log >nul && echo 1 >connecte
if not exist connecte if exist ssh.log type ssh.log

:cut
rem Seulement les processus de ce dossier-ci. / Only the processes of this very folder.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Get-CimInstance Win32_Process | Where-Object { @('ssh.exe','chrome.exe','msedge.exe','brave.exe','firefox.exe') -contains $_.Name -and $_.CommandLine -like ('*' + $env:TOKEN + '\*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" <nul
exit /b 0

rem Processus a part : le tunnel. / Separate process: the tunnel.
:tunnel
if not defined TOKEN exit /b 1
if not defined WORK exit /b 1
"%SSH%" -N -T -F none -i "%WORK%\cle" -o IdentitiesOnly=yes -o IdentityAgent=none -o PreferredAuthentications=publickey -o UserKnownHostsFile=hote -o GlobalKnownHostsFile=hote -o HostKeyAlias=parabellum -o StrictHostKeyChecking=yes -o CheckHostIP=no -o UpdateHostKeys=no -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -E ssh.log -o LogLevel=VERBOSE -L 127.0.0.1:%PORT%:127.0.0.1:@PORT_INVITE@ -p %3 -l @COMPTE@ %2
echo 1 >fini
exit

rem Processus a part : le navigateur, toujours avec un profil neuf, jamais le profil habituel.
rem Separate process: the browser, always with a new profile, never the usual one.
:browser
if not defined TOKEN exit /b 1
if not defined WORK exit /b 1
set "PROFILE=%WORK%\profil"
mkdir "%PROFILE%" || goto manual
set "CHROMIUM="
for %%P in (
  "%ProgramFiles%\Google\Chrome\Application\chrome.exe"
  "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
  "%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"
  "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
  "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"
  "%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe"
  "%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"
  "%LOCALAPPDATA%\Chromium\Application\chrome.exe"
) do if not defined CHROMIUM if exist "%%~P" set "CHROMIUM=%%~P"
if not defined CHROMIUM goto firefox
call :opened
start "" /wait "%CHROMIUM%" "--user-data-dir=%PROFILE%" --proxy-server=socks5://127.0.0.1:%PORT% "--proxy-bypass-list=<-loopback>" "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" --force-webrtc-ip-handling-policy=disable_non_proxied_udp --disable-quic --no-first-run --no-default-browser-check --disable-sync --disable-background-networking about:blank
echo 1 >ferme
exit

:firefox
set "FIREFOX="
for %%P in (
  "%ProgramFiles%\Mozilla Firefox\firefox.exe"
  "%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe"
  "%LOCALAPPDATA%\Mozilla Firefox\firefox.exe"
) do if not defined FIREFOX if exist "%%~P" set "FIREFOX=%%~P"
if not defined FIREFOX goto manual
set "JS=%PROFILE%\user.js"
>>"%JS%" echo user_pref("network.proxy.type", 1);
>>"%JS%" echo user_pref("network.proxy.socks", "127.0.0.1");
>>"%JS%" echo user_pref("network.proxy.socks_port", %PORT%);
>>"%JS%" echo user_pref("network.proxy.socks_version", 5);
>>"%JS%" echo user_pref("network.proxy.socks_remote_dns", true);
>>"%JS%" echo user_pref("network.proxy.socks5_remote_dns", true);
>>"%JS%" echo user_pref("network.proxy.no_proxies_on", "");
>>"%JS%" echo user_pref("network.proxy.allow_hijacking_localhost", true);
>>"%JS%" echo user_pref("network.proxy.failover_direct", false);
>>"%JS%" echo user_pref("network.trr.mode", 5);
>>"%JS%" echo user_pref("network.dns.disablePrefetch", true);
>>"%JS%" echo user_pref("network.http.http3.enable", false);
>>"%JS%" echo user_pref("network.captive-portal-service.enabled", false);
>>"%JS%" echo user_pref("network.connectivity-service.enabled", false);
>>"%JS%" echo user_pref("media.peerconnection.enabled", false);
>>"%JS%" echo user_pref("browser.startup.page", 0);
>>"%JS%" echo user_pref("browser.startup.homepage", "about:blank");
>>"%JS%" echo user_pref("browser.startup.homepage_override.mstone", "ignore");
>>"%JS%" echo user_pref("startup.homepage_welcome_url", "");
>>"%JS%" echo user_pref("browser.aboutwelcome.enabled", false);
>>"%JS%" echo user_pref("browser.shell.checkDefaultBrowser", false);
>>"%JS%" echo user_pref("datareporting.policy.dataSubmissionEnabled", false);
>>"%JS%" echo user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
call :opened
start "" /wait "%FIREFOX%" -wait-for-browser -no-remote -profile "%PROFILE%" about:blank
echo 1 >ferme
exit

:opened
echo   Navigateur ouvert : seule cette fenetre passe par le Mac.
echo   Browser opened: only that window goes through the Mac.
exit /b 0

:manual
echo.
echo   Aucun navigateur trouve. Reglez vous-meme un navigateur a part :
echo   No browser found. Set up a separate browser yourself:
echo.
echo       SOCKS5   127.0.0.1   port %PORT%   (DNS a travers le mandataire / DNS through the proxy)
echo.
echo   Pour arreter : fermer cette fenetre. / To stop: close this window.
exit

:used
echo   Cle utilisee : demandez-en une autre pour recommencer.
echo   Key used: ask for another one to start again.

:stop
rem Une seule ligne : elle efface aussi ce fichier. / A single line: it also erases this file.
cd /d "%SystemRoot%" & "%SystemRoot%\System32\ping.exe" -n 3 127.0.0.1 >nul & rmdir /s /q "%WORK%" & echo   Termine. / Done. & pause & exit
