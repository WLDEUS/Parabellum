$ErrorActionPreference = 'Continue'
$src = "$PWD\tmpwin"; $W = "C:\pbt"; mkdir $W | Out-Null; Get-Command sshd -ErrorAction SilentlyContinue
& python -m pip install -q asyncssh 2>&1 | Select-Object -Last 1
$git = "C:\Program Files\Git\usr\bin"
& ssh.exe -V
& "$git\ssh-keygen.exe" -q -t ed25519 -N '""' -f /c/pbt/hk; & "$git\ssh-keygen.exe" -q -t ed25519 -N '""' -f /c/pbt/k
$usr = $env:USERNAME
$pub = (Get-Content $W\k.pub -Raw).Trim(); $hpub = (Get-Content $W\hk.pub -Raw).Trim()
[IO.File]::WriteAllText("$W\ak", "restrict,port-forwarding,command=`"/usr/bin/false`" $pub`n")
[IO.File]::WriteAllText("$W\conf", "Port 18822`nHostKey /c/pbt/hk`nAuthorizedKeysFile /c/pbt/ak`nStrictModes no`nPidFile none`nPasswordAuthentication no`nAllowTcpForwarding yes`nMaxSessions 0`nLogLevel VERBOSE`n")
function Sshd { $script:sp = Start-Process python -ArgumentList "$src\srv.py" -RedirectStandardError "$W\sshd.log" -RedirectStandardOutput "$W\sshd.out" -NoNewWindow -PassThru; Start-Sleep 4 }
[IO.File]::WriteAllText("$W\proxy.py", @'
import socket, threading
s = socket.socket(); s.bind(("127.0.0.1", 17090)); s.listen(50)
def h(c):
    try:
        c.recv(300); c.sendall(b"\x05\x00"); r = c.recv(300)
        open(r"C:\pbt\proxy.log", "ab").write(r[4:] + b"\n")
        c.sendall(b"\x05\x00\x00\x01\0\0\0\0\0\0"); c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello"); c.close()
    except Exception: pass
while True: threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
'@)
$proxy = Start-Process python -ArgumentList "$W\proxy.py" -PassThru -NoNewWindow
function Stick($name, $tpl, $once) {
  $u = "$W\$name\Cle-VPN"; mkdir "$u\donnees" -Force | Out-Null
  Copy-Item $W\k "$u\donnees\cle"; Copy-Item $W\k.pub "$u\donnees\cle.pub"; [IO.File]::WriteAllText("$u\donnees\hote", "parabellum $hpub`n")
  $t = (Get-Content "$src\$tpl" -Raw).Replace('@ADRESSES@', '127.0.0.1@18822').Replace('@COMPTE@', $usr).Replace('@PORT_INVITE@', '17090').Replace('@PORT_PROXY@', '17081').Replace('@UNE_FOIS@', $once)
  $t = ($t -replace "`r", '') -replace "`n", "`r`n"
  [IO.File]::WriteAllText("$u\Demarrer-Windows.cmd", $t); $u
}
function Run($u, $name) {
  [IO.File]::WriteAllText("$W\in.txt", "yes`r`n`r`n`r`n")
  Start-Process cmd.exe -ArgumentList '/d','/c',"$u\Demarrer-Windows.cmd" -RedirectStandardInput "$W\in.txt" -RedirectStandardOutput "$W\$name.txt" -RedirectStandardError "$W\$name.err" -NoNewWindow -PassThru
}
function Left { "left: dirs=" + @(Get-ChildItem "$env:LOCALAPPDATA\Temp\cle-vpn-*" -ErrorAction SilentlyContinue).Count + " ssh=" + @(Get-Process ssh -ErrorAction SilentlyContinue).Count + " browsers=" + @(Get-CimInstance Win32_Process | ? { $_.CommandLine -like '*cle-vpn-*' -and $_.Name -match 'chrome|edge|firefox' }).Count }
function WaitText($f, $t, $s) { for ($i = 0; $i -lt $s; $i++) { if ((Get-Content "$W\$f" -Raw -ErrorAction SilentlyContinue) -match $t) { return "OK [$t] after $i s" }; Start-Sleep 1 }; "MISSING [$t] after $s s" }
function WaitExit($p, $s) { if ($p.WaitForExit($s * 1000)) { "launcher ended" } else { "LAUNCHER STILL RUNS"; & taskkill /T /F /PID $p.Id } }
function Show($n) { "--- $n"; Get-Content "$W\$n.txt" | Select-Object -Last 9; Get-Content "$W\$n.err" | ? { $_ -notmatch "redirection" } | Select-Object -Last 6 }
$d = Sshd; Start-Sleep 2
"##### guest: opens, proxy works, browser closed"
$u = Stick 'g1' 'invite.cmd' '1'; $p = Run $u 'g1'; WaitText 'g1.txt' 'Browser opened' 40; Start-Sleep 5
$b = Get-CimInstance Win32_Process | ? { $_.CommandLine -like '*--user-data-dir=*cle-vpn-*--proxy-server*' -and $_.CommandLine -notlike '*--type=*' } | Select-Object -First 1
"browser: " + $b.CommandLine
if ($b.CommandLine -match 'socks5://127.0.0.1:(\d+)') { "through tunnel: " + (& curl.exe -s -m 10 --socks5-hostname "127.0.0.1:$($Matches[1])" http://example.test/) }
Left; Stop-Process -Id $b.ProcessId -Force; WaitExit $p 30; Show 'g1'; Left
"##### guest: key removed"
$u = Stick 'g2' 'invite.cmd' '1'; $p = Run $u 'g2'; WaitText 'g2.txt' 'Browser opened' 40; Start-Sleep 5; Left
Rename-Item "$W\g2" 'g2-gone'; WaitExit $p 40; Show 'g2'; Left
"##### guest: connection lost"
$u = Stick 'g3' 'invite.cmd' '1'; $p = Run $u 'g3'; WaitText 'g3.txt' 'Browser opened' 40; Start-Sleep 4
Stop-Process -Id $sp.Id -Force; WaitExit $p 40; Show 'g3'; Left
"##### guest: refused then accepted"
$u = Stick 'g4' 'invite.cmd' '1'; $p = Run $u 'g4'; Start-Sleep 12; $d = Sshd; WaitText 'g4.txt' 'Browser opened' 60; Show 'g4'
Rename-Item "$W\g4" 'g4-gone'; WaitExit $p 40; Left
"##### exit key once"
$u = Stick 'e1' 'demarrer.cmd' '1'; $p = Run $u 'e1'; Start-Sleep 8
"exit proxy: " + (& curl.exe -s -m 10 --socks5-hostname 127.0.0.1:17081 -o NUL -w '%{http_code}' https://api.github.com/)
Stop-Process -Id $sp.Id -Force; WaitExit $p 40; Show 'e1'; Left
"--- sshd"; Get-Content $W\sshd.out, $W\sshd.log | Select-Object -Last 15
Stop-Process -Id $proxy.Id -Force
