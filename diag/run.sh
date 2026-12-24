#!/bin/bash
# Throwaway probe on a disposable runner: how sing-box attributes connections to applications on macOS.
set -uo pipefail
cd "$(dirname "$0")"
V=1.14.11; W=$(mktemp -d); A=com.apple/250.Parabellum
curl -sL -o $W/sb.tgz https://github.com/SagerNet/sing-box/releases/download/v$V/sing-box-$V-darwin-arm64.tar.gz; tar xzf $W/sb.tgz -C $W; SB=$(ls $W/sing-box-*/sing-box)
swiftc -O -o $W/net net.swift
for a in Chosen Other; do sudo mkdir -p /Applications/PB$a.app/Contents/MacOS; sudo cp /usr/bin/curl $W/net /Applications/PB$a.app/Contents/MacOS/; done
C=/Applications/PBChosen.app/Contents/MacOS; O=/Applications/PBOther.app/Contents/MacOS
IP=$(dig +short example.com A @1.1.1.1 | head -1); echo "example.com $IP"
IF=$(route -n get default | awk '/interface/{print $2}'); SVC=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IF)" | head -1 | sed 's/^([0-9]*) //'); echo "$IF $SVC"
networksetup -getdnsservers "$SVC"; sw_vers -productVersion; sudo pfctl -s info 2>/dev/null | head -1
clean() { sudo pfctl -a $A -F all 2>/dev/null; sudo networksetup -setdnsservers "$SVC" empty; sudo pkill -9 sing-box; }
trap clean EXIT; (sleep 150; sudo pfctl -a $A -F all; sudo networksetup -setdnsservers "$SVC" empty; sudo pkill -9 sing-box) >/dev/null 2>&1 &
python3 socks.py 19050 $IP > $W/socks.log 2>&1 & SP=$!
python3 gen.py 19050 53 '^(/System/Volumes/Data)?/Applications/PBChosen\.app/' $W/c.json; $SB check -c $W/c.json
start() { B=$(ifconfig -l); sudo $SB --disable-color run -c $W/c.json -D $W > $W/sb.log 2>&1 & sleep 4; T=""; for i in $(ifconfig -l); do case " $B " in *" $i "*) ;; *) T=$i;; esac; done; echo "tun=$T"; }
start
sudo networksetup -setdnsservers "$SVC" 127.0.0.1; sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
cat > $W/pf <<P
pass quick on lo0 all
pass quick on $T all
pass out quick proto { tcp udp } all user root
block return out quick proto { tcp udp } to any port { 53 853 }
pass out quick inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }
block return out quick all
P
sudo pfctl -a $A -f $W/pf 2>&1 | grep -v ALTQ; sudo pfctl -E 2>&1 | tail -1; sudo pfctl -s rules 2>/dev/null
sudo tcpdump -i $IF -n -l "port 53 or host $IP" > $W/td.log 2>/dev/null &
sleep 2
t() { echo "--- $1"; shift; local n=$(wc -l < $W/socks.log); "$@" 2>&1 | tail -2; sleep 0.5; echo "  socks:"; tail -n +$((n+1)) $W/socks.log | sort | uniq -c; }
c() { "$1" -sS -m 15 -o /dev/null -w '%{http_code} %{remote_ip}\n' "$2"; }
dscacheutil -q host -a name example.com
t "chosen curl" c $C/curl https://example.com/
t "other curl" c $O/curl https://example.com/
t "system curl" c /usr/bin/curl https://example.com/
for i in 1 2 3 4 5; do t "chosen curl $i" c $C/curl https://example.com/; done
for m in urlsession nwtls nwudp; do t "chosen $m" $C/net $m example.com; t "other $m" $O/net $m example.com; done
t "chosen hard-coded DNS" dig +short +time=3 +tries=1 example.com @8.8.8.8
t "other udp http3-like" $O/net nwudp cloudflare.com
t "chosen by IP" $C/curl -sS -m 10 -k -o /dev/null -w '%{http_code}\n' https://$IP/
t "chosen onion" c $C/curl http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion/
echo "TXT"; t "txt" dig +short +time=4 +tries=1 TXT example.com @127.0.0.1
echo "=== burst"; n=$(wc -l < $W/socks.log); PIDS=""; for i in $(seq 40); do $C/curl -s -m 10 -o /dev/null https://example.com/ & PIDS="$PIDS $!"; $O/curl -s -m 10 -o /dev/null https://example.com/ & PIDS="$PIDS $!"; done; wait $PIDS; sleep 1; tail -n +$((n+1)) $W/socks.log | sort | uniq -c
echo "=== socks down"; kill $SP; sleep 1; t "chosen" c $C/curl https://example.com/; t "other" c $O/curl https://example.com/
echo "=== sing-box killed"; echo "en0 traffic to host so far:"; grep -c "$IP" $W/td.log; cp $W/td.log $W/td1.log
sudo pkill -9 sing-box; sleep 1; ifconfig -l
t "chosen" c $C/curl https://$IP/; t "other" c $O/curl https://$IP/; t "root by ip" sudo curl -k -sS -m 10 -o /dev/null -w '%{http_code}\n' https://$IP/
t "dns to router" dig +short +time=2 +tries=1 example.com @1.1.1.1
echo "=== restart"; start; sudo sed -i '' "s/on utun[0-9]* /on $T /" $W/pf; sudo pfctl -a $A -f $W/pf 2>/dev/null; t "other" c $O/curl https://example.com/
echo "=== port 53 on $IF"; grep '\.53[ :]' $W/td.log | head -20
echo "=== process paths by outbound"; grep -oE 'found process path: .*' $W/sb.log | sort | uniq -c | sort -rn | head -40
grep -iE 'failed to search|process' $W/sb.log | grep -v 'found process path' | head; grep -E 'socks\[tor-rest\]' $W/sb.log | head -20; grep -E 'ERROR|FATAL' $W/sb.log | sort | uniq -c | head -20
