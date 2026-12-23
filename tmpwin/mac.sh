set +e +o pipefail
curl -sfL -o sb.tgz https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-darwin-arm64.tar.gz; tar xzf sb.tgz; SB=$(ls -d "$PWD"/sing-box-*/sing-box); echo "SB=$SB"; "$SB" version | head -1
f() { grep -v "^ *Compiling\|^ *Downloaded\|\.\.\. ok$" | tail -${1:-60}; }
export PB_REQUIRE_SSHD=1 T="--locked --target aarch64-apple-darwin -p pb-vpn --test vpn_key"
echo "##### user, fake"; cargo test --locked --target aarch64-apple-darwin -p pb-vpn 2>&1 | f
export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER="sudo -E"
echo "##### root, fake"; cargo test $T 2>&1 | f
echo "##### root, real sing-box"; PB_TEST_SING_BOX="$SB" cargo test $T -- --nocapture > real.txt 2>&1; f 70 < real.txt
echo "##### profile by hand"
D=/private/var/db/pbinv; sudo mkdir -m 755 $D; sudo cp "$SB" $D/sing-box; sudo mkdir -m 755 $D/c
grep -m1 '^{' real.txt | python3 -c "
import sys,json; c=json.load(sys.stdin); c['inbounds'][0]['listen_port']=17090; print(json.dumps(c))" | sudo tee $D/c/sing-box.json > /dev/null
sudo cp crates/pb-vpn/src/vpnkey/invite.sb $D/i.sb; sudo chmod 644 $D/i.sb $D/c/sing-box.json; sudo chmod 755 $D/sing-box
sudo -u nobody /usr/bin/sandbox-exec -f $D/i.sb -D ENGINE=$D/sing-box -D DIR=$D/c $D/sing-box --disable-color run -c $D/c/sing-box.json -D $D/c > sb.log 2>&1 &
sleep 4; X="curl -s -m 12 -o /dev/null -w %{http_code}:%{errormsg}\n"
echo "public by name: $($X --socks5-hostname 127.0.0.1:17090 https://api.github.com/)"
echo "public by ip: $($X -k --socks5 127.0.0.1:17090 https://api.github.com/)"
python3 -m http.server 18181 >/dev/null 2>&1 & sleep 1
IP=$(ipconfig getifaddr en0); echo "direct lan ok: $($X http://$IP:18181/)"
echo "lan: $($X --socks5-hostname 127.0.0.1:17090 http://$IP:18181/)"; echo "loop: $($X --socks5-hostname 127.0.0.1:17090 http://127.0.0.1:18181/)"; echo "localhost: $($X --socks5-hostname 127.0.0.1:17090 http://localhost:18181/)"
ps -axo pid,uid,gid,command | grep '[s]ing-box'; echo "--- log"; tail -20 sb.log
sudo log show --last 1m --style compact --predicate 'sender == "Sandbox" and eventMessage contains "sing-box"' | cut -c1-200 | sort -u -k6 | tail -25
