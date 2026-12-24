//! A whole direct transfer, and the SOCKS proxy, over a real, private Tor network. Run by
//! `scripts/test-transfer-tor.sh`, which starts the network and names its folder in `PB_TEST_TOR_NET`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arti_client::config::TorClientConfigBuilder;
use pb_transfer::{
    fetch, open, proxy, seal, serve, CancellationToken, ExposeSecret, FetchEvent, Limits, Outcome,
    ProxyStatus, ServeEvent, ServeOptions, Source, TorConfig, TransferLink,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

/// The configuration of `TorConfig::public`, with the authorities of the private network and without the rules
/// that relays on one address cannot satisfy.
fn private(net: &Path, state_root: &Path, role: &str) -> TorConfig {
    let dir = state_root.join(role);
    let vanguards = if role == "send" { "full" } else { "auto" };
    let mut text = format!(
        "[storage]\ncache_dir = {:?}\nstate_dir = {:?}\n\
         [storage.permissions]\ndangerously_trust_everyone = true\n\
         [storage.keystore.primary]\nkind = \"ephemeral\"\n\
         [vanguards]\nmode = \"{vanguards}\"\n\
         [system.memory]\nmax = \"512 MiB\"\n[path_rules]\nipv4_subnet_family_prefix = 33\nipv6_subnet_family_prefix = 129\n",
        dir.join("cache"),
        dir.join("state"),
    );
    // One line per authority: v3 identity, RSA fingerprint, OR port.
    let mut identities = Vec::new();
    text.push_str("[tor_network]\nfallback_caches = [\n");
    let authorities = fs::read_to_string(net.join("auths")).unwrap();
    for (index, line) in authorities.lines().enumerate() {
        let [v3, rsa, port] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("auths: {line:?}");
        };
        let ed =
            fs::read_to_string(net.join(format!("a{}/fingerprint-ed25519", index + 1))).unwrap();
        let ed = ed.split_whitespace().nth(1).unwrap();
        writeln!(
            text,
            "{{ rsa_identity = {rsa:?}, ed_identity = {ed:?}, orports = [\"127.0.0.1:{port}\"] }},"
        )
        .unwrap();
        identities.push(v3.to_owned());
    }
    write!(
        text,
        "]\n[tor_network.authorities]\nv3idents = {identities:?}\n"
    )
    .unwrap();
    let builder: TorClientConfigBuilder = toml::from_str(&text).unwrap();
    TorConfig::private_network_for_tests(state_root, builder.build().unwrap())
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => files.extend(files_under(&path)),
            false => files.push(path),
        }
    }
    files
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a private Tor network: scripts/test-transfer-tor.sh"]
async fn transfer_over_a_private_tor_network() {
    let begun = Instant::now();
    let step = |what: &str| println!("{:>5.1} s  {what}", begun.elapsed().as_secs_f32());
    let net = PathBuf::from(std::env::var_os("PB_TEST_TOR_NET").expect("PB_TEST_TOR_NET"));
    let work = tempfile::tempdir().unwrap();
    let state = work.path().join("tor");

    let folder = work.path().join("dossier");
    fs::create_dir_all(folder.join("sous-dossier")).unwrap();
    let big: Vec<u8> = (0..1_000_000u32)
        .flat_map(|i| i.to_le_bytes())
        .take(1_000_000)
        .collect();
    fs::write(folder.join("gros.bin"), &big).unwrap();
    fs::write(folder.join("sous-dossier/note.txt"), "bonjour").unwrap();

    let mut sealed = tempfile::tempfile().unwrap();
    let (key, _) = seal(&[folder], None, &mut sealed).unwrap();
    let size = sealed.metadata().unwrap().len();

    // Sender.
    let (ready, address) = oneshot::channel();
    let ready = Mutex::new(Some(ready));
    let send_config = private(&net, &state, "send");
    let send_state = state.clone();
    let send_net = net.clone();
    let sender = tokio::spawn(async move {
        let options = ServeOptions {
            lifetime: Duration::from_secs(600),
        };
        let events = |event: ServeEvent| {
            if let ServeEvent::Ready { onion } = event {
                ready.lock().unwrap().take().unwrap().send(onion).unwrap();
            }
        };
        serve(
            &send_config,
            sealed,
            options,
            &events,
            &CancellationToken::new(),
        )
        .await
    });
    let onion = timeout(Duration::from_secs(200), address)
        .await
        .unwrap()
        .unwrap();

    step("address answers");

    // One transfer per role at a time.
    let second = serve(
        &private(&send_net, &send_state, "send"),
        tempfile::tempfile().unwrap(),
        ServeOptions {
            lifetime: Duration::from_secs(1),
        },
        &|_| {},
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(second.unwrap_err().code(), "busy");

    // The address reaches the recipient inside a link.
    let link = TransferLink {
        source: Source::onion(&onion).unwrap(),
        key,
    };
    let text = link.to_secret_url().unwrap();
    let link: TransferLink = text.expose_secret().parse().unwrap();

    // Recipient.
    let receive_config = private(&net, &state, "receive");
    let mut received = tempfile::tempfile().unwrap();
    let fetched = fetch(
        &receive_config,
        &link.source,
        &mut received,
        10_000_000,
        &|_| {},
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    step("downloaded");
    assert_eq!(fetched.bytes, size);
    assert!(!sender.is_finished());
    let inbox = work.path().join("inbox");
    fs::create_dir(&inbox).unwrap();
    let limits = Limits::new(10_000_000);
    let opened = open(&received, &link.key, None, &inbox, "recu", limits, |_| {}).unwrap();
    assert!(fs::read(opened.folder.join("dossier/gros.bin")).unwrap() == big);
    assert_eq!(
        fs::read(opened.folder.join("dossier/sous-dossier/note.txt")).unwrap(),
        b"bonjour"
    );

    fetched.acknowledge().await.unwrap();
    let outcome = timeout(Duration::from_secs(60), sender)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.unwrap(), Outcome::Delivered { confirmed: true });

    step("receipt received, service stopped");

    // Nothing about the service stays on the disk: neither its state nor its address.
    assert!(!state.join("send/state/hss").exists());
    let label = onion.strip_suffix(".onion").unwrap();
    for path in files_under(&state) {
        let data = fs::read(&path).unwrap();
        let found = data
            .windows(label.len())
            .any(|w| w.eq_ignore_ascii_case(label.as_bytes()));
        assert!(!found, "address found in {path:?}");
    }

    // The address no longer answers. Tor either says so at once or keeps trying for two minutes: a live service
    // took about a second above, twenty of silence are enough.
    let cancel = CancellationToken::new();
    let seen = Mutex::new(Vec::new());
    let events = |event| {
        match event {
            FetchEvent::Retrying { .. } => cancel.cancel(),
            FetchEvent::Connecting => {
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    sleep(Duration::from_secs(20)).await;
                    cancel.cancel();
                });
            }
            _ => {}
        }
        seen.lock().unwrap().push(event);
    };
    let mut out = tempfile::tempfile().unwrap();
    let gone = fetch(
        &receive_config,
        &link.source,
        &mut out,
        10_000_000,
        &events,
        &cancel,
    )
    .await;
    step("address gone");
    assert_eq!(gone.err().unwrap().code(), "cancelled");
    let seen = seen.lock().unwrap();
    assert!(seen.contains(&FetchEvent::Connecting));
    assert!(!seen
        .iter()
        .any(|e| matches!(e, FetchEvent::Progress { .. })));
}

/// Sends one `CONNECT` as `user`. Returns the code of the reply, and the connection.
async fn socks(port: u16, user: &str, host: &str, to: u16) -> (u8, TcpStream) {
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut bytes = vec![5, 1, 2, 1, user.len() as u8];
    bytes.extend(user.as_bytes());
    bytes.extend([1, b'x', 5, 1, 0, 3, host.len() as u8]);
    bytes.extend(host.as_bytes());
    bytes.extend(to.to_be_bytes());
    client.write_all(&bytes).await.unwrap();
    let mut answer = [0; 14];
    client.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[..5], [5, 2, 1, 0, 5]);
    (answer[5], client)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a private Tor network: scripts/test-transfer-tor.sh"]
async fn proxy_over_a_private_tor_network() {
    let begun = Instant::now();
    let step = |what: &str| println!("{:>5.1} s  {what}", begun.elapsed().as_secs_f32());
    let net = PathBuf::from(std::env::var_os("PB_TEST_TOR_NET").expect("PB_TEST_TOR_NET"));
    let work = tempfile::tempdir().unwrap();
    let state = work.path().join("tor");

    // The destination: the onion service of a transfer.
    let mut sealed = tempfile::tempfile().unwrap();
    let file = work.path().join("note.txt");
    fs::write(&file, "bonjour").unwrap();
    seal(&[file], None, &mut sealed).unwrap();
    let (ready, address) = oneshot::channel();
    let ready = Mutex::new(Some(ready));
    let send_config = private(&net, &state, "send");
    let stop_sender = CancellationToken::new();
    let sender = tokio::spawn({
        let stop = stop_sender.clone();
        async move {
            let options = ServeOptions {
                lifetime: Duration::from_secs(600),
            };
            let events = |event: ServeEvent| {
                if let ServeEvent::Ready { onion } = event {
                    ready.lock().unwrap().take().unwrap().send(onion).unwrap();
                }
            };
            serve(&send_config, sealed, options, &events, &stop).await
        }
    });
    let onion = timeout(Duration::from_secs(200), address)
        .await
        .unwrap()
        .unwrap();
    step("onion service answers");

    // The second start finds the directory of the network in the cache.
    for start in ["first start", "second start"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let last = Arc::new(Mutex::new(None::<ProxyStatus>));
        let stop = CancellationToken::new();
        let server = tokio::spawn({
            let (config, last, stop) = (private(&net, &state, "apps"), last.clone(), stop.clone());
            async move {
                let publish = |status: &ProxyStatus| *last.lock().unwrap() = Some(status.clone());
                proxy::run(&config, listener, publish, &stop).await
            }
        });
        let ready = async {
            while !last.lock().unwrap().as_ref().is_some_and(|s| s.ready) {
                sleep(Duration::from_millis(100)).await;
            }
        };
        timeout(Duration::from_secs(120), ready).await.unwrap();
        assert_eq!(last.lock().unwrap().as_ref().unwrap().percent, 100);
        step(start);

        for user in ["app-1", "app-2"] {
            let (code, mut stream) = socks(port, user, &onion, 80).await;
            assert_eq!(code, 0);
            let request = format!("HEAD / HTTP/1.1\r\nHost: {onion}\r\n\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut answer = [0; 15];
            stream.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"HTTP/1.1 200 OK");
            step(user);
        }

        // Neither this machine nor, without any exit relay, the rest of the world.
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local.local_addr().unwrap().port();
        for host in ["127.0.0.1", "localhost", "example.com"] {
            let (code, _) = socks(port, "app-1", host, local_port).await;
            assert_ne!(code, 0, "{host}");
        }
        let direct = timeout(Duration::from_millis(100), local.accept()).await;
        assert!(direct.is_err(), "connected without Tor");
        step("no other way out");

        stop.cancel();
        timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }
    stop_sender.cancel();
    let _ = sender.await.unwrap();
}
