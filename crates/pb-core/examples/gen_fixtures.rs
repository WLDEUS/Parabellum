//! Writes one JSON fixture per IPC payload type, so the Swift side (`app/Tests`) can check it decodes
//! exactly what the Rust daemon emits.
//!
//! `cargo run -p pb-core --example gen_fixtures -- app/Tests/ParabellumKitTests/Fixtures`

use pb_core::config::{AliasProvider, Config, VpnBackend, VpnMode};
use pb_core::ipc::*;
use pb_core::model::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn detection() -> Detection {
    Detection {
        engine: DetectionEngine::Yara,
        name: "MacOS.Stealer.AMOS".into(),
        severity: Severity::High,
        confidence: 0.95,
        details: Some("rule macos_amos_osascript_prompt".into()),
    }
}

fn report() -> ScanReport {
    ScanReport {
        path: "/Users/q/Downloads/Installer.dmg!/Installer.app/Contents/MacOS/Installer".into(),
        sha256: Some("a".repeat(64)),
        size: 123_456,
        kind: FileKind::MachO,
        verdict: Verdict::Malicious,
        score: 0.97,
        detections: vec![
            detection(),
            Detection {
                engine: DetectionEngine::ClamAv,
                name: "Osx.Trojan.Amos-1".into(),
                severity: Severity::Critical,
                confidence: 1.0,
                details: None,
            },
        ],
        signing: Some(SigningInfo {
            signed: true,
            valid: true,
            adhoc: true,
            ..Default::default()
        }),
        error: None,
        duration_ms: 42,
        cached: false,
    }
}

fn job(state: JobState) -> ScanJobSummary {
    ScanJobSummary {
        job_id: "5f8e2c1a-0000-4000-8000-000000000001".into(),
        origin: ScanOrigin::Manual,
        paths: vec!["/Users/q/Downloads".into()],
        state,
        started_at: 1_793_000_000,
        finished_at: if state == JobState::Running {
            None
        } else {
            Some(1_793_000_060)
        },
        files_scanned: 1534,
        bytes_scanned: 987_654_321,
        threats: 1,
        errors: 2,
        current_path: if state == JobState::Running {
            Some("/Users/q/Downloads/x.zip".into())
        } else {
            None
        },
    }
}

fn alert() -> Alert {
    Alert {
        id: 12,
        ts: 1_793_000_100,
        kind: AlertKind::Malware,
        severity: Severity::Critical,
        title: "Menace mise en quarantaine".into(),
        message: "MacOS.Stealer.AMOS détecté dans Installer.dmg".into(),
        path: Some("/Users/q/Downloads/Installer.dmg".into()),
        sha256: Some("a".repeat(64)),
        device_id: None,
        persistence_id: None,
        quarantine_id: Some("1b4e28ba-2fa1-11d2-883f-0016d3cca427".into()),
        process_pid: None,
        process_path: None,
        process_started_at: None,
        network_id: None,
        open_section: None,
        status: AlertStatus::Open,
        actions: vec![
            AlertAction::Restore,
            AlertAction::ReportFalsePositive,
            AlertAction::Acknowledge,
        ],
    }
}

fn device(kind: DeviceKind) -> DeviceInfo {
    let mut details = BTreeMap::new();
    details.insert("location_id".into(), "0x01100000".into());
    DeviceInfo {
        id: "hid:05ac:024f:0x01100000".into(),
        kind,
        name: "USB Keyboard".into(),
        vendor: Some("Unknown Vendor".into()),
        vendor_id: Some(0x05ac),
        product_id: Some(0x024f),
        serial: None,
        transport: Some("USB".into()),
        details,
        first_seen: 1_793_000_200,
        last_seen: 1_793_000_200,
        connected: true,
        trust: DeviceTrust::Unknown,
        baseline: false,
    }
}

fn persistence() -> PersistenceItem {
    PersistenceItem {
        id: "0123456789abcdef".into(),
        kind: PersistenceKind::LaunchAgent,
        label: Some("com.apple.updater.helper".into()),
        path: "/Users/q/Library/LaunchAgents/com.apple.updater.helper.plist".into(),
        program: Some("/Users/q/.local/helper".into()),
        arguments: vec!["/Users/q/.local/helper".into(), "--daemon".into()],
        user: Some("q".into()),
        signing: Some(SigningInfo::default()),
        program_sha256: Some("b".repeat(64)),
        first_seen: 1_793_000_300,
        last_seen: 1_793_000_300,
        status: PersistenceStatus::New,
        verdict: Some(Verdict::Suspicious),
    }
}

fn component() -> ComponentStatus {
    ComponentStatus {
        name: "lulu".into(),
        display_name: "LuLu (pare-feu sortant)".into(),
        installed_version: Some("3.1.5".into()),
        latest_version: Some("3.1.6".into()),
        state: ComponentState::UpdateAvailable,
        last_check: Some(1_793_000_400),
        auto_update: true,
        required: false,
        message: None,
        action_url: Some("https://objective-see.org/products/lulu.html".into()),
    }
}

fn db_status() -> DbStatus {
    DbStatus {
        version: Some("2026.10.25.1".into()),
        built_at: Some(1_793_000_000),
        previous_version: Some("2026.10.24.1".into()),
        last_check: Some(1_793_000_500),
        last_success: Some(1_793_000_500),
        last_error: None,
        malware_hashes: 812_345,
        yara_rules: 431,
        blocked_domains: 402_113,
        clamav_version: Some("ClamAV 1.4.3/27800".into()),
        ml_model_version: Some("2026.10.20".into()),
        // --- ML model info (ml-files) ---
        models: vec![
            ModelInfo {
                name: "macho".into(),
                display_name: "Classifieur Mach-O".into(),
                loaded: true,
                version: Some("2026.10.20".into()),
                features_version: 2,
                threshold: Some(0.9375),
                trees: Some(214),
                calibration: Some("isotonic".into()),
                trained_at: Some(1_792_900_000),
                metrics: ModelMetrics {
                    roc_auc: Some(0.9981),
                    pr_auc: Some(0.9712),
                    tpr_at_threshold: Some(0.884),
                    fpr_at_threshold: Some(0.0004),
                    tpr_at_fpr_0_1: Some(0.902),
                    brier: Some(0.0213),
                    n_pos: Some(1830),
                    n_neg: Some(14_210),
                    holdout_pos: Some(366),
                    holdout_neg: Some(2842),
                    holdout_since: Some(1_790_000_000),
                    families: Some(41),
                },
                error: None,
            },
            ModelInfo {
                name: "script".into(),
                display_name: "Classifieur de scripts".into(),
                loaded: false,
                features_version: 1,
                error: Some("Modèle incompatible avec cette version de Parabellum : en attente du prochain entraînement.".into()),
                ..Default::default()
            },
        ],
    }
}

fn dns() -> DnsStatus {
    DnsStatus {
        enabled: true,
        running: true,
        listen: "127.0.0.1:53".into(),
        blocked_domains: 402_113,
        list_version: Some("2026.10.25.1".into()),
        queries_blocked_24h: Some(5321),
        managed_services: vec!["Wi-Fi".into(), "USB 10/100/1000 LAN".into()],
        message: None,
        failed_open: false,
        paused_until: None,
        private_relay: true,
        relay_active: true,
    }
}

fn status() -> StatusInfo {
    StatusInfo {
        version: pb_core::VERSION.into(),
        protection: ProtectionState::Degraded,
        paused_until: None,
        issues: vec!["Accès complet au disque non accordé à parabellumd".into()],
        realtime: RealtimeStatus {
            fsevents: true,
            eslogger: false,
            full_disk_access: false,
            persistence_monitor: true,
            device_monitor: true,
        },
        db: db_status(),
        open_alerts: 3,
        quarantined: 1,
        last_scan: Some(1_793_000_060),
        last_full_scan: Some(1_792_900_000),
        dns_enabled: true,
        on_battery: false,
        components_needing_attention: 2,
        ml_enabled: true,
        uptime_secs: 3600,
        rss_bytes: 58_000_000,
        // ----- Travel mode -----
        travel_active: true,
        high_risk: true,
        warnings: vec![
            "Signatures ClamAV : pas de mise à jour réussie depuis plus de 3 jours".into(),
        ],
        open_threats: 1,
        update_sources: vec![
            UpdateSourceStatus {
                source: "db".into(),
                label: "Base de menaces".into(),
                enabled: true,
                last_success: Some(1_793_000_000),
                last_error: None,
                stale: false,
            },
            UpdateSourceStatus {
                source: "clamav".into(),
                label: "Signatures ClamAV".into(),
                enabled: true,
                last_success: Some(1_792_600_000),
                last_error: Some("freshclam: connexion refusée".into()),
                stale: true,
            },
        ],
        scan_isolation: "sandbox".into(),
        isolation_message: None,
        clamd_state: "stopped".into(),
    }
}

// ----- Travel mode -----
fn travel_status() -> TravelStatus {
    TravelStatus {
        active: true,
        high_risk: false,
        since: Some(1_793_000_200),
        automatic: false,
        network: Some("Gare-WiFi-Gratuit".into()),
        changes: vec![
            TravelItem {
                id: "vpn_mode".into(),
                label: "VPN toujours actif".into(),
            },
            TravelItem {
                id: "stealth".into(),
                label: "Mode furtif du coupe-feu".into(),
            },
        ],
        warnings: vec!["Blocage DNS indisponible : dnscrypt-proxy absent".into()],
        message: None,
        untrusted_network: true,
    }
}

/// Stricter level ("Mode Haut risque").
fn travel_status_high_risk() -> TravelStatus {
    let item = |id: &str, label: &str| TravelItem {
        id: id.into(),
        label: label.into(),
    };
    TravelStatus {
        high_risk: true,
        changes: vec![
            item("block_all", "Toutes les connexions entrantes bloquées"),
            item("block_new_volumes", "Nouveaux volumes externes démontés"),
        ],
        warnings: vec!["Blocage des nouveaux claviers non activé : clavier non approuvé".into()],
        untrusted_network: false,
        ..travel_status()
    }
}

fn visibility_report() -> VisibilityReport {
    let area = |kind, state, max, low, high, total, checked, found| VisibilityArea {
        kind,
        state,
        max,
        low,
        high,
        total,
        checked,
        found,
        checked_at: (kind != VisibilityAreaKind::Brokers).then_some(1_793_000_000),
        source: if kind == VisibilityAreaKind::Brokers {
            VisibilitySource::ErasureRequests
        } else {
            VisibilitySource::XposedOrNot
        },
    };
    let action = |kind, severity, count, names: &[&str]| VisibilityAction {
        kind,
        severity,
        count,
        names: names.iter().map(|n| n.to_string()).collect(),
    };
    VisibilityReport {
        computed_at: 1_793_600_000,
        low: Some(25),
        high: Some(75),
        areas: vec![
            area(
                VisibilityAreaKind::Leaks,
                VisibilityState::Partial,
                50,
                15,
                33,
                2,
                1,
                1,
            ),
            area(
                VisibilityAreaKind::Accounts,
                VisibilityState::Partial,
                15,
                3,
                9,
                2,
                1,
                1,
            ),
            area(
                VisibilityAreaKind::Brokers,
                VisibilityState::Partial,
                35,
                7,
                35,
                5,
                1,
                1,
            ),
        ],
        actions: vec![
            action(
                VisibilityActionKind::ChangePasswords,
                Severity::High,
                1,
                &["ExampleShop"],
            ),
            action(
                VisibilityActionKind::AnswerBrokers,
                Severity::Medium,
                1,
                &["Acme Data"],
            ),
            action(
                VisibilityActionKind::CheckAddresses,
                Severity::Medium,
                1,
                &[],
            ),
            action(
                VisibilityActionKind::ContactBrokers,
                Severity::Medium,
                4,
                &["Bêta Ads", "Gamma"],
            ),
        ],
    }
}

// ----- Tor mode -----
fn tor_status() -> TorStatus {
    TorStatus {
        enabled: true,
        state: TorState::Reconnecting,
        percent: 45,
        apps: vec![
            TorAppInfo {
                path: "/Applications/Firefox.app".into(),
                name: "Firefox".into(),
                uses_webkit: false,
                missing: false,
            },
            TorAppInfo {
                path: "/Applications/Ancienne.app".into(),
                name: "Ancienne".into(),
                uses_webkit: true,
                missing: true,
            },
        ],
        uncovered: vec![TorUncovered {
            app: "Firefox".into(),
            path: "/usr/bin/git".into(),
        }],
        message: Some("Tor : réseau injoignable".into()),
    }
}

// ----- Mac identity traces -----
fn identity_status() -> IdentityStatus {
    IdentityStatus {
        active: true,
        since: Some(1_793_000_200),
        computer_name: Some("Mac".into()),
        local_host_name: Some("Mac-2".into()),
        host_name: Some("Mac".into()),
        names_neutral: true,
        bonjour_quiet: Some(true),
        restart_needed: true,
        wifi: WifiAddressState::Private,
        wired: Some(vec!["USB 10/100/1000 LAN".into()]),
        warnings: vec!["Le nom d'hôte n'a pas pu être changé.".into()],
        message: Some("Modifié entre-temps, conservé tel quel : nom de l'ordinateur.".into()),
        record_lost: false,
    }
}

fn network(current: bool) -> NetworkInfo {
    NetworkInfo {
        id: "gw:00:24:d4:a1:b2:c3".into(),
        name: "Livebox-1234".into(),
        interface: "en0".into(),
        gateway_ip: Some("192.168.1.254".into()),
        gateway_mac: Some("00:24:d4:a1:b2:c3".into()),
        ssid: Some("Livebox-1234".into()),
        security: Some("WPA2 Personal".into()),
        trusted: true,
        first_seen: 1_792_900_000,
        last_seen: 1_793_000_000,
        current,
    }
}

fn vpn_status() -> VpnStatus {
    VpnStatus {
        mode: VpnMode::UntrustedNetworks,
        backend: VpnBackend::SingBox,
        state: VpnState::Connected,
        wanted: true,
        manual_override: Some(true),
        profile: Some(VpnProfileInfo {
            name: "Paris".into(),
            protocol: "vless".into(),
            server: "203.0.113.9".into(),
            port: 443,
            transport: Some("reality".into()),
            imported_at: 1_792_950_000,
            warnings: vec![],
        }),
        external_service: None,
        connected_since: Some(1_793_000_000),
        interface: Some("utun5".into()),
        kill_switch: KillSwitchState::Armed,
        network: Some(network(true)),
        last_leak_test: Some(LeakTestResult {
            ts: 1_793_000_200,
            ok: false,
            vpn_connected: true,
            public_ipv4: Some("203.0.113.9".into()),
            public_ipv6: None,
            home_ipv4: Some("198.51.100.20".into()),
            dns_servers: vec!["127.0.0.1".into()],
            checks: vec![
                LeakCheck {
                    id: "ipv4".into(),
                    ok: true,
                    detail: "IP publique du serveur VPN".into(),
                },
                LeakCheck {
                    id: "ipv6".into(),
                    ok: false,
                    detail: "IPv6 joignable hors du tunnel".into(),
                },
            ],
        }),
        engine_installed: true,
        message: None,
    }
}

fn removal_request(status: RemovalStatus) -> RemovalRequest {
    RemovalRequest {
        id: "2f1c8a4e-0000-4000-8000-000000000002".into(),
        broker_id: "acxiom".into(),
        broker_name: "Acxiom".into(),
        broker_email: Some("privacy@acxiom.example".into()),
        status,
        created_at: 1_792_000_000,
        sent_at: Some(1_792_100_000),
        due_at: Some(1_794_692_000),
        reminded_at: None,
        closed_at: None,
        opt_out_url: None,
        draft_path: None,
        note: None,
        last_error: None,
        last_reply_at: Some(1_794_700_000),
        last_reply_kind: Some(ReplyKind::Acknowledged),
        last_reply_summary: Some("Accusé de réception, réponse sous 30 jours.".into()),
    }
}

// ----- Activity report & Mac cleaning -----

fn activity_report() -> ActivityReport {
    ActivityReport {
        period: ReportPeriod::Month,
        start: 1_790_809_200,
        end: 1_793_487_600,
        from_date: "2026-10-01".into(),
        to_date: "2026-10-31".into(),
        elapsed_secs: 2_678_400,
        generated_at: 1_793_500_000,
        files_scanned: 15_234,
        threats_detected: 2,
        quarantined: 1,
        false_positives_reported: 1,
        persistence_new: 3,
        devices_new: 2,
        scans: 41,
        scans_by_origin: vec![
            NamedCount {
                name: "realtime".into(),
                count: 37,
            },
            NamedCount {
                name: "manual".into(),
                count: 4,
            },
        ],
        top_detections: vec![NamedCount {
            name: "MacOS.Stealer.AMOS".into(),
            count: 2,
        }],
        behavior_detections: 1,
        db_updates: 30,
        db_version: Some("2026.10.31.1".into()),
        component_updates: vec!["clamav 1.4.3 -> 1.5.0".into()],
        dns_blocked_queries: Some(40_211),
        top_blocked_domains: vec![NamedCount {
            name: "doubleclick.net".into(),
            count: 5_120,
        }],
        vpn_connected_secs: 1_512_000,
        leak_tests: 12,
        leak_tests_failed: 1,
        network_alerts: 2,
        alerts_total: 9,
        top_alert_kinds: vec![
            NamedCount {
                name: "network".into(),
                count: 4,
            },
            NamedCount {
                name: "malware".into(),
                count: 2,
            },
        ],
        privacy: Some(RemovalSummary {
            total: 40,
            queued: 2,
            waiting_answer: 20,
            overdue: 3,
            completed: 15,
            needs_action: 0,
            next_send_at: None,
        }),
        removal_requests_sent: 25,
        removal_requests_completed: 15,
        breaches_found: 1,
        breach_names: vec!["ExempleShop".into()],
        daily: vec![
            ReportDay {
                date: "2026-10-01".into(),
                files_scanned: 512,
                threats: 0,
                quarantined: 0,
                dns_blocked: 1_310,
                vpn_connected_secs: 43_200,
            },
            ReportDay {
                date: "2026-10-02".into(),
                files_scanned: 498,
                threats: 1,
                quarantined: 1,
                dns_blocked: 1_402,
                vpn_connected_secs: 0,
            },
        ],
    }
}

fn clean_scan() -> CleanScanReport {
    CleanScanReport {
        generated_at: 1_793_500_000,
        duration_ms: 8_412,
        home: "/Users/q".into(),
        total_size: 9_850_000_000,
        reclaimable_size: 4_350_000_000,
        categories: vec![
            CleanCategoryReport {
                category: CleanCategory::Caches,
                title: "Caches des applications".into(),
                description: "Recréés automatiquement par les applications.".into(),
                safety: CleanSafety::Safe,
                size: 350_000_000,
                selected_size: 350_000_000,
                items: vec![CleanItem {
                    id: "0a1b2c3d4e5f6071".into(),
                    path: "/Users/q/Library/Caches/com.spotify.client".into(),
                    name: "Spotify".into(),
                    size: 350_000_000,
                    files: 1_204,
                    modified: Some(1_793_400_000),
                    last_used: None,
                    safety: CleanSafety::Safe,
                    selected: true,
                    in_use: false,
                    bundle_id: Some("com.spotify.client".into()),
                    note: None,
                }],
                truncated: false,
                trashable: true,
                error: None,
            },
            CleanCategoryReport {
                category: CleanCategory::LargeFiles,
                title: "Gros fichiers anciens".into(),
                description: "Plus de 500 Mo, pas ouverts depuis 6 mois.".into(),
                safety: CleanSafety::Review,
                size: 5_500_000_000,
                selected_size: 0,
                items: vec![CleanItem {
                    id: "1a2b3c4d5e6f7081".into(),
                    path: "/Users/q/Documents/VM/ubuntu.qcow2".into(),
                    name: "ubuntu.qcow2".into(),
                    size: 5_500_000_000,
                    files: 1,
                    modified: Some(1_770_000_000),
                    last_used: Some(1_770_000_000),
                    safety: CleanSafety::Review,
                    selected: false,
                    in_use: false,
                    bundle_id: None,
                    note: Some("image de machine virtuelle".into()),
                }],
                truncated: false,
                trashable: true,
                error: None,
            },
            CleanCategoryReport {
                category: CleanCategory::Trash,
                title: "Corbeille".into(),
                description: "Vider la corbeille est définitif.".into(),
                safety: CleanSafety::Moderate,
                size: 0,
                selected_size: 0,
                items: vec![],
                truncated: false,
                trashable: false,
                error: Some(
                    "Corbeille illisible : autorise Parabellum dans Accès complet au disque."
                        .into(),
                ),
            },
        ],
        warnings: vec!["~/Library/Containers : accès refusé".into()],
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "fixtures".into()));
    std::fs::create_dir_all(&dir)?;
    let w = |name: &str, v: serde_json::Value| -> Result<(), Box<dyn std::error::Error>> {
        std::fs::write(
            dir.join(format!("{name}.json")),
            serde_json::to_string_pretty(&v)? + "\n",
        )?;
        Ok(())
    };

    // Payloads
    w("status", serde_json::to_value(status())?)?;
    // ----- Travel mode -----
    w("travel_status", serde_json::to_value(travel_status())?)?;
    w(
        "travel_status_default",
        serde_json::to_value(TravelStatus::default())?,
    )?;
    w(
        "travel_status_high_risk",
        serde_json::to_value(travel_status_high_risk())?,
    )?;
    // ----- Tor mode -----
    w("tor_status", serde_json::to_value(tor_status())?)?;
    w(
        "tor_status_default",
        serde_json::to_value(TorStatus::default())?,
    )?;
    std::fs::write(
        dir.join("tor_event.jsonl"),
        serde_json::to_string(&DaemonEvent::Tor(tor_status()))? + "\n",
    )?;
    // ----- Mac identity traces -----
    w("identity_status", serde_json::to_value(identity_status())?)?;
    w(
        "identity_status_default",
        serde_json::to_value(IdentityStatus::default())?,
    )?;
    w("scan_report", serde_json::to_value(report())?)?;
    w("job_running", serde_json::to_value(job(JobState::Running))?)?;
    w(
        "job_detail",
        serde_json::to_value(ScanJobDetail {
            summary: job(JobState::Finished),
            findings: vec![report()],
        })?,
    )?;
    w("alerts", serde_json::to_value(vec![alert()])?)?;
    w(
        "posture",
        serde_json::to_value(vec![
            PostureCheck {
                id: "sip".into(),
                title: "Protection de l'intégrité du système (SIP)".into(),
                ok: true,
                severity: Severity::High,
                detail: "SIP activée".into(),
                fix: String::new(),
            },
            PostureCheck {
                id: "firewall".into(),
                title: "Coupe-feu de l'application".into(),
                ok: false,
                severity: Severity::Medium,
                detail: "Coupe-feu désactivé".into(),
                fix: "Réglages Système > Réseau > Coupe-feu : activer".into(),
            },
        ])?,
    )?;
    w(
        "quarantine",
        serde_json::to_value(vec![QuarantineEntry {
            id: "1b4e28ba-2fa1-11d2-883f-0016d3cca427".into(),
            original_path: "/Users/q/Downloads/Installer.dmg".into(),
            sha256: "a".repeat(64),
            size: 123_456,
            detections: vec![detection()],
            quarantined_at: 1_793_000_100,
            owner_uid: 501,
            owner_gid: 20,
            mode: 0o644,
            reason: "auto".into(),
        }])?,
    )?;
    w("persistence", serde_json::to_value(vec![persistence()])?)?;
    w(
        "devices",
        serde_json::to_value(vec![device(DeviceKind::Hid), {
            let mut d = device(DeviceKind::Volume);
            d.id = "vol:7C3B2A10-1111-2222-3333-444455556666".into();
            d.name = "KINGSTON".into();
            d.trust = DeviceTrust::Trusted;
            d.connected = false;
            d.details
                .insert("mount_point".into(), "/Volumes/KINGSTON".into());
            d
        }])?,
    )?;
    w("components", serde_json::to_value(vec![component()])?)?;
    w("dns", serde_json::to_value(dns())?)?;
    w(
        "adblock",
        serde_json::to_value(AdblockStatus {
            chrome_ublock: ExtensionState::Enabled,
            safari_ublock: ExtensionState::NotInstalled,
            dns: dns(),
            chrome_store_url:
                "https://chromewebstore.google.com/detail/ddkjiahejlhfcafbddmgiahcphecmpfh".into(),
            safari_store_url: "https://apps.apple.com/app/ublock-origin-lite/id6745342698".into(),
        })?,
    )?;
    w("config", serde_json::to_value(Config::default())?)?;
    let daily = DailyReport {
        date: "2026-11-24".into(),
        generated_at: 1_795_500_000,
        verdict: DailyVerdict::Attention,
        headline: "Quelques points à vérifier.".into(),
        highlights: vec!["1 alerte élevée non vue(s).".into()],
        summary: "Hier, Parabellum a analysé 1 234 fichiers et levé 2 alertes.".into(),
        summary_source: SummarySource::LocalAi,
        summary_model: Some("qwen3:4b".into()),
        facts: DailyFacts {
            period_start: 1_795_392_000,
            period_end: 1_795_478_400,
            protection_now: ProtectionState::Active,
            unseen_high: 1,
            top_unseen: vec![DailyAlertLine {
                id: 42,
                ts: 1_795_450_000,
                severity: Severity::High,
                kind: AlertKind::Persistence,
                title: "Nouvel agent de lancement".into(),
            }],
            alerts_yesterday: 2,
            files_scanned_yesterday: 1_234,
            dns_blocked_yesterday: Some(250),
            db_version: Some("2026.11.23.1".into()),
            db_age_hours: Some(9),
            ..Default::default()
        },
    };
    w("daily_report", serde_json::to_value(&daily)?)?;
    w(
        "daily_reports",
        serde_json::to_value(vec![daily.summary_line()])?,
    )?;
    w(
        "weekly_report",
        serde_json::to_value(WeeklyReport {
            week_start: 1_792_540_800,
            week_end: 1_793_145_600,
            files_scanned: 15_234,
            threats_detected: 2,
            quarantined: 1,
            false_positives_reported: 0,
            persistence_new: 1,
            devices_new: 3,
            db_updates: 7,
            db_version: Some("2026.10.25.1".into()),
            component_updates: vec!["clamav 1.4.3 -> 1.5.0".into()],
            top_detections: vec![NamedCount {
                name: "MacOS.Stealer.AMOS".into(),
                count: 2,
            }],
            dns_blocked_queries: Some(40_211),
        })?,
    )?;
    w(
        "ping",
        serde_json::to_value(PingResponse {
            version: pb_core::VERSION.into(),
            protocol: PROTOCOL_VERSION,
        })?,
    )?;
    w(
        "job_started",
        serde_json::to_value(JobStarted {
            job_id: "5f8e2c1a-0000-4000-8000-000000000001".into(),
        })?,
    )?;

    // VPN, behaviour guard, privacy payloads.
    w("vpn_status", serde_json::to_value(vpn_status())?)?;
    w(
        "vpn_status_default",
        serde_json::to_value(VpnStatus::default())?,
    )?;
    w(
        "networks",
        serde_json::to_value(vec![network(true), {
            let mut n = network(false);
            n.id = "gw:12:34:56:78:9a:bc".into();
            n.name = "Gare-WiFi".into();
            n.ssid = Some("Gare-WiFi".into());
            n.security = None;
            n.gateway_ip = None;
            n.trusted = false;
            n
        }])?,
    )?;
    w(
        "vpn_services",
        serde_json::to_value(vec![ExternalVpnService {
            name: "Shadowrocket".into(),
            provider: Some("com.liguangming.Shadowrocket".into()),
            state: VpnState::Disconnected,
        }])?,
    )?;
    w(
        "guard_status",
        serde_json::to_value(GuardStatus {
            stealer_detection: true,
            ransomware_detection: true,
            canaries: vec!["/Users/q/Documents/.~0000-budget.xlsx".into()],
            snapshots_enabled: true,
            last_snapshot: Some(1_793_000_000),
            snapshot_error: None,
            suspended: vec![SuspendedProcess {
                pid: 4242,
                path: "/private/tmp/locker".into(),
                since: 1_793_000_300,
                alert_id: Some(31),
            }],
            detections_7d: 2,
        })?,
    )?;
    w(
        "snapshots",
        serde_json::to_value(vec![
            SnapshotInfo {
                name: "com.apple.TimeMachine.2026-10-29-120000.local".into(),
                created_at: Some(1_793_012_400),
                ours: true,
            },
            SnapshotInfo {
                name: "com.apple.os.update-ABCDEF".into(),
                created_at: None,
                ours: false,
            },
        ])?,
    )?;
    w(
        "identity",
        serde_json::to_value(IdentityProfile {
            full_name: "C****** M*****".into(),
            emails: vec!["c***@example.com".into()],
            phones: vec![],
            postal_address: String::new(),
            previous_addresses: vec![],
            birth_date: String::new(),
            country: "FR".into(),
        })?,
    )?;
    w(
        "brokers",
        serde_json::to_value(vec![BrokerInfo {
            id: "acxiom".into(),
            name: "Acxiom".into(),
            email: Some("privacy@acxiom.example".into()),
            website: Some("https://www.acxiom.com".into()),
            opt_out_url: None,
            region: "global".into(),
            category: "marketing".into(),
            source: "eraser".into(),
            form_origins: Vec::new(),
            form_recipe: None,
        }])?,
    )?;
    w(
        "removal_requests",
        serde_json::to_value(vec![removal_request(RemovalStatus::Sent), {
            let mut r = removal_request(RemovalStatus::NeedsForm);
            r.id = "2f1c8a4e-0000-4000-8000-000000000003".into();
            r.broker_email = None;
            r.sent_at = None;
            r.due_at = None;
            r.opt_out_url = Some("https://example.com/opt-out".into());
            r
        }])?,
    )?;
    w(
        "removal_summary",
        serde_json::to_value(RemovalSummary {
            total: 120,
            queued: 80,
            waiting_answer: 30,
            overdue: 2,
            completed: 6,
            needs_action: 4,
            next_send_at: Some(1_793_050_000),
        })?,
    )?;
    let form_plan = FormPlan {
        request_id: "2f1c8a4e-0000-4000-8000-000000000003".into(),
        broker_id: "acme".into(),
        broker_name: "Acme Data".into(),
        url: "https://optout.acme.example/rgpd".into(),
        origins: vec!["https://optout.acme.example".into()],
        source: FormSource::SignedList,
        mode: FormMode::Review,
        fields: vec![
            PlannedField {
                selector: "#name".into(),
                key: Some(IdentityKey::FullName),
                fill: PlannedValue::Text("Camille Martin".into()),
            },
            PlannedField {
                selector: "#gdpr".into(),
                key: None,
                fill: PlannedValue::Check,
            },
            PlannedField {
                selector: "#reason".into(),
                key: None,
                fill: PlannedValue::Choice("Effacement".into()),
            },
        ],
        submit: Some("button[type=submit]".into()),
        success_text: Some("Votre demande a bien été reçue".into()),
        success_path: None,
        recipe_hash: "ab".repeat(32),
    };
    w("form_plan", serde_json::to_value(&form_plan)?)?;
    w(
        "form_report",
        serde_json::to_value(FormReport {
            outcome: FormOutcome::Unconfirmed,
            request: removal_request(RemovalStatus::NeedsYou),
        })?,
    )?;
    w(
        "mail_draft",
        serde_json::to_value(MailDraft {
            request_id: "2f1c8a4e-0000-4000-8000-000000000002".into(),
            to: "privacy@acxiom.example".into(),
            subject: "Demande d'effacement (article 17 du RGPD)".into(),
            body: "Madame, Monsieur,\n\nJe vous demande d'effacer mes données.\n".into(),
        })?,
    )?;
    w(
        "complaint",
        serde_json::to_value(ComplaintDraft {
            authority: "CNIL".into(),
            url: "https://www.cnil.fr/fr/plaintes".into(),
            text: "Plainte".into(),
        })?,
    )?;
    w(
        "breaches",
        serde_json::to_value(vec![BreachFinding {
            email: "c.m@example.com".into(),
            breach: "ExampleShop".into(),
            breach_date: Some("2024-05-01".into()),
            data_classes: vec!["Email addresses".into(), "Passwords".into()],
            first_seen: 1_793_000_000,
            new: true,
            handled_at: None,
        }])?,
    )?;
    w(
        "breaches_handled",
        serde_json::to_value(vec![BreachFinding {
            email: "c.m@example.com".into(),
            breach: "OldForum".into(),
            breach_date: Some("2016".into()),
            data_classes: vec!["Usernames".into()],
            first_seen: 1_792_000_000,
            new: false,
            handled_at: Some(1_793_500_000),
        }])?,
    )?;
    w(
        "visibility_report",
        serde_json::to_value(visibility_report())?,
    )?;
    w(
        "visibility_report_default",
        serde_json::to_value(VisibilityReport::default())?,
    )?;
    w(
        "aliases",
        serde_json::to_value(vec![EmailAlias {
            id: "42".into(),
            email: "shop.x7k2@addy.example".into(),
            label: "boutique".into(),
            provider: AliasProvider::Addy,
            created_at: 1_793_000_000,
            active: true,
        }])?,
    )?;
    w(
        "behavior_alert",
        serde_json::to_value({
            let mut a = alert();
            a.id = 31;
            a.kind = AlertKind::Behavior;
            a.title = "Rançongiciel suspendu".into();
            a.path = None;
            a.sha256 = None;
            a.quarantine_id = None;
            a.process_pid = Some(4242);
            a.process_path = Some("/private/tmp/locker".into());
            a.network_id = Some("gw:00:24:d4:a1:b2:c3".into());
            a.actions = vec![
                AlertAction::KillProcess,
                AlertAction::ResumeProcess,
                AlertAction::TrustNetwork,
            ];
            a
        })?,
    )?;

    // ----- Activity report & Mac cleaning -----
    w("activity_report", serde_json::to_value(activity_report())?)?;
    w("report_alert", {
        let mut a = alert();
        a.id = 40;
        a.kind = AlertKind::System;
        a.severity = Severity::Info;
        a.title = "Ton rapport d'octobre est prêt".into();
        a.message = "15 234 fichiers analysés, 2 menaces, 40 211 requêtes bloquées.".into();
        a.path = None;
        a.sha256 = None;
        a.quarantine_id = None;
        a.actions = vec![AlertAction::Acknowledge];
        a.open_section = Some("report?period=month&month=2026-10".into());
        serde_json::to_value(a)?
    })?;
    w("clean_scan", serde_json::to_value(clean_scan())?)?;
    w(
        "clean_apply",
        serde_json::to_value(CleanApplyReport {
            dry_run: false,
            freed_bytes: 1_200_000_000,
            trashed_bytes: 350_000_000,
            cleaned: 2,
            skipped: 1,
            failed: 0,
            results: vec![
                CleanItemResult {
                    category: CleanCategory::Caches,
                    path: "/Users/q/Library/Caches/com.spotify.client".into(),
                    outcome: CleanOutcome::MovedToTrash,
                    bytes: 350_000_000,
                    trashed_as: Some("/Users/q/.Trash/com.spotify.client 2".into()),
                    message: None,
                },
                CleanItemResult {
                    category: CleanCategory::Trash,
                    path: "/Users/q/.Trash".into(),
                    outcome: CleanOutcome::Deleted,
                    bytes: 1_200_000_000,
                    trashed_as: None,
                    message: None,
                },
                CleanItemResult {
                    category: CleanCategory::BrowserCaches,
                    path: "/Users/q/Library/Caches/Google/Chrome".into(),
                    outcome: CleanOutcome::Skipped,
                    bytes: 0,
                    trashed_as: None,
                    message: Some("utilisé par une application ouverte".into()),
                },
            ],
        })?,
    )?;

    // Whole server lines (response + every event kind) as JSON-lines.
    let mut lines = Vec::new();
    lines.push(serde_json::to_string(&ResponseEnvelope::ok(1, &status()))?);
    lines.push(serde_json::to_string(&ResponseEnvelope::ok_empty(2))?);
    lines.push(serde_json::to_string(&ResponseEnvelope::err(
        3,
        IpcError::new(ErrorCode::NotFound, "alerte introuvable"),
    ))?);
    let events = vec![
        DaemonEvent::Alert(alert()),
        DaemonEvent::ScanProgress(job(JobState::Running)),
        DaemonEvent::ScanFinished(job(JobState::Finished)),
        DaemonEvent::StatusChanged(status()),
        DaemonEvent::Device(DeviceEvent {
            device: device(DeviceKind::Hid),
            change: DeviceChange::New,
            initial: false,
        }),
        DaemonEvent::UpdateFinished(UpdateResult {
            target: UpdateTarget::All,
            ok: true,
            started_at: 1_793_000_000,
            finished_at: 1_793_000_090,
            messages: vec!["Base 2026.10.25.1 installée".into(), "ClamAV à jour".into()],
            new_db_version: Some("2026.10.25.1".into()),
        }),
        DaemonEvent::Component(component()),
        DaemonEvent::Quarantined(QuarantineEntry {
            id: "1b4e28ba-2fa1-11d2-883f-0016d3cca427".into(),
            original_path: "/Users/q/Downloads/eicar.com".into(),
            sha256: "c".repeat(64),
            size: 68,
            detections: vec![detection()],
            quarantined_at: 1_793_000_100,
            owner_uid: 501,
            owner_gid: 20,
            mode: 0o644,
            reason: "auto".into(),
        }),
        DaemonEvent::Vpn(vpn_status()),
    ];
    for e in &events {
        lines.push(serde_json::to_string(e)?);
    }
    std::fs::write(dir.join("server_lines.jsonl"), lines.join("\n") + "\n")?;

    // ----- Intelligence -----
    w(
        "intel_status",
        serde_json::to_value(IntelligenceStatus {
            behavior: BehaviorStatus {
                enabled: true,
                learning: false,
                learning_progress: 1.0,
                learning_started_at: Some(1_761_400_000),
                learning_until: Some(1_762_004_800),
                events_observed: 182_345,
                profiles: 412,
                behaviors: 3_120,
                anomalies_24h: 1,
                anomalies_7d: 3,
                baseline_bytes: 96_512,
                recent_anomalies: vec![BehaviorAnomaly {
                    id: "00ff00ff00ff00ff".into(),
                    ts: 1_762_100_000,
                    process: "/Library/Backup/agent".into(),
                    kind: AnomalyKind::Interpreter,
                    summary: "agent lance un interpréteur inhabituel (zsh)".into(),
                    details: vec!["lance un interpréteur inhabituel (zsh)".into()],
                    score: 0.9,
                    alert_id: Some(42),
                    marked_normal: false,
                }],
                message: None,
            },
            domains: DomainIntelStatus {
                enabled: true,
                dns_active: true,
                model_loaded: true,
                block_enabled: false,
                alert_threshold: 0.93,
                block_threshold: 0.99,
                scored_total: 5_210,
                scored_24h: 640,
                flagged_total: 2,
                blocked_count: 0,
                top_flagged: vec![FlaggedDomain {
                    domain: "paypal.com.secure-login.xyz".into(),
                    registrable: "secure-login.xyz".into(),
                    score: 0.991,
                    first_seen: 1_762_090_000,
                    last_seen: 1_762_090_100,
                    hits: 3,
                    reasons: vec!["La marque « paypal » apparaît dans un sous-domaine".into()],
                    blocked: false,
                    allowed: false,
                    alert_id: Some(41),
                }],
                message: None,
            },
            models: vec![
                IntelModelInfo {
                    id: "domain".into(),
                    name: "Domaines (hameçonnage, typosquatting)".into(),
                    loaded: true,
                    version: Some("2026.11.13".into()),
                    threshold: Some(0.93),
                    metrics: BTreeMap::from([
                        ("auc".to_string(), 0.995),
                        ("fpr_at_threshold".to_string(), 0.0004),
                    ]),
                    detail: Some("LightGBM".into()),
                },
                IntelModelInfo {
                    id: "behavior".into(),
                    name: "Comportement (appris sur ce Mac)".into(),
                    loaded: true,
                    version: None,
                    threshold: Some(0.75),
                    metrics: BTreeMap::new(),
                    detail: None,
                },
            ],
        })?,
    )?;
    w(
        "intel_status_default",
        serde_json::to_value(IntelligenceStatus::default())?,
    )?;
    w(
        "domain_verdict",
        serde_json::to_value(DomainVerdictInfo {
            domain: "paypa1-login.xyz".into(),
            registrable: Some("paypa1-login.xyz".into()),
            score: Some(0.97),
            flagged: true,
            would_block: false,
            source: Some("model".into()),
            skipped: None,
            reasons: vec!["Ressemble à « paypal » (1 faute(s) de frappe)".into()],
            allowed: false,
        })?,
    )?;
    w(
        "domain_verdict_skipped",
        serde_json::to_value(DomainVerdictInfo {
            domain: "printer.local".into(),
            registrable: None,
            score: None,
            flagged: false,
            would_block: false,
            source: None,
            skipped: Some("nom local".into()),
            reasons: vec![],
            allowed: false,
        })?,
    )?;

    // ----- Local network & permissions audit -----
    let lan_device = |mac: &str, ip: &str, t: LanDeviceType| LanDevice {
        mac: mac.into(),
        ipv4: Some(ip.into()),
        ipv6: vec![],
        hostname: None,
        mdns_name: None,
        name: None,
        vendor: None,
        private_mac: false,
        device_type: t,
        model: None,
        services: vec![],
        open_ports: vec![],
        ports_checked_at: None,
        first_seen: 1_793_000_000,
        last_seen: 1_793_000_900,
        online: true,
        trusted: false,
        baseline: true,
        is_gateway: false,
        is_self: false,
    };
    let mut router = lan_device("00:24:d4:a1:b2:c3", "192.168.1.1", LanDeviceType::Router);
    router.vendor = Some("Freebox SAS".into());
    router.is_gateway = true;
    router.ipv6 = vec!["fe80::1".into()];
    let mut tv = lan_device("90:dd:5d:11:22:33", "192.168.1.30", LanDeviceType::Tv);
    tv.vendor = Some("Apple, Inc.".into());
    tv.hostname = Some("Apple-TV.local".into());
    tv.mdns_name = Some("Salon".into());
    tv.model = Some("AppleTV11,1".into());
    tv.services = vec!["_airplay._tcp".into(), "_raop._tcp".into()];
    tv.trusted = true;
    tv.name = Some("Apple TV du salon".into());
    let mut phone = lan_device("3a:5f:12:9c:7e:01", "192.168.1.41", LanDeviceType::Unknown);
    phone.private_mac = true;
    phone.baseline = false;
    phone.open_ports = vec![62078];
    phone.ports_checked_at = Some(1_793_000_950);
    let lan_status = LanStatus {
        enabled: true,
        scanning: false,
        progress: 1.0,
        phase: None,
        network: Some(LanNetwork {
            id: "gw:00:24:d4:a1:b2:c3".into(),
            name: "Livebox-1234".into(),
            interface: "en0".into(),
            subnet: Some("192.168.1.0/24".into()),
            trusted: true,
            current: true,
            last_scan: Some(1_793_000_900),
            last_scan_mode: Some(LanScanMode::Active),
            devices: vec![router, tv, phone],
        }),
        networks: vec![LanNetworkSummary {
            id: "gw:00:24:d4:a1:b2:c3".into(),
            name: "Livebox-1234".into(),
            trusted: true,
            current: true,
            devices: 3,
            unknown: 1,
            last_scan: Some(1_793_000_900),
        }],
        message: None,
        interval_minutes: 15,
    };
    w("lan_status", serde_json::to_value(&lan_status)?)?;
    let scanning = LanStatus {
        scanning: true,
        progress: 0.4,
        phase: Some("Balayage léger du sous-réseau".into()),
        message: Some("Réseau non marqué de confiance : seuls les caches système sont lus.".into()),
        interval_minutes: 15,
        ..Default::default()
    };
    std::fs::write(
        dir.join("lan_event.jsonl"),
        serde_json::to_string(&DaemonEvent::Lan(scanning))? + "\n",
    )?;
    let adhoc = SigningInfo {
        signed: true,
        valid: true,
        adhoc: true,
        team_id: None,
        identifier: Some("com.example.clicker".into()),
        authority: None,
        notarized: None,
        apple: false,
    };
    let report = PermissionsReport {
        generated_at: 1_793_001_000,
        grants: vec![
            TccGrant {
                id: "0123456789abcdef".into(),
                service: "kTCCServiceAccessibility".into(),
                service_label: "Accessibilité".into(),
                client: "com.example.clicker".into(),
                client_is_path: false,
                app_name: Some("Clicker".into()),
                app_path: Some("/Applications/Clicker.app".into()),
                installed: Some(true),
                auth: TccAuthValue::Allowed,
                system_wide: true,
                last_modified: Some(1_792_000_000),
                target: None,
                target_name: None,
                signing: Some(adhoc.clone()),
                risk: Severity::High,
                reasons: vec!["App signée « ad hoc » (sans identité de développeur)".into()],
                settings_url: Some(
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
                        .into(),
                ),
            },
            TccGrant {
                id: "fedcba9876543210".into(),
                service: "kTCCServiceAppleEvents".into(),
                service_label: "Automatisation".into(),
                client: "/usr/local/bin/helper".into(),
                client_is_path: true,
                app_name: Some("helper".into()),
                app_path: None,
                installed: Some(false),
                auth: TccAuthValue::Allowed,
                system_wide: false,
                last_modified: None,
                target: Some("com.apple.finder".into()),
                target_name: Some("Finder".into()),
                signing: None,
                risk: Severity::Low,
                reasons: vec![
                    "App introuvable sur ce Mac : autorisation orpheline à réinitialiser".into(),
                ],
                settings_url: None,
            },
        ],
        system_db_read: true,
        user_db_read: true,
        configuration_profiles: vec!["Profil Wi-Fi du bureau".into()],
        errors: vec![],
    };
    w("permissions_report", serde_json::to_value(&report)?)?;
    let ext = ExtensionsReport {
        generated_at: 1_793_001_100,
        extensions: vec![BrowserExtension {
            id: "chrome:Personnel:cjpalhdlnbpafiamejdnhcphjbkeiagm".into(),
            browser: "chrome".into(),
            profile: "Personnel".into(),
            extension_id: "cjpalhdlnbpafiamejdnhcphjbkeiagm".into(),
            name: "uBlock Origin".into(),
            version: Some("1.62.0".into()),
            enabled: Some(true),
            from_store: Some(true),
            unpacked: false,
            permissions: vec!["webRequest".into(), "tabs".into()],
            host_permissions: vec!["<all_urls>".into()],
            risk: Severity::High,
            reasons: vec!["Peut lire et modifier toutes les pages web".into()],
            path: None,
        }],
        errors: vec!["Safari : pluginkit n'a pas répondu".into()],
    };
    w("extensions_report", serde_json::to_value(&ext)?)?;
    w(
        "tcc_reset",
        serde_json::to_value(TccResetResult {
            ok: true,
            service: "Camera".into(),
            bundle_id: "us.zoom.xos".into(),
            message: "Autorisation « Camera » retirée à us.zoom.xos.".into(),
        })?,
    )?;

    // Every request kind, as the Swift client must encode them (one per line).
    let reqs = vec![
        Request::Ping,
        Request::Status,
        Request::Scan {
            paths: vec!["/Users/q/Downloads".into()],
            recursive: true,
            use_clamav: Some(true),
            report_only: false,
        },
        Request::CancelScan { job_id: "j".into() },
        Request::ListJobs { limit: 20 },
        Request::GetJob { job_id: "j".into() },
        Request::ListAlerts {
            limit: 50,
            include_resolved: false,
            before_id: None,
        },
        Request::ResolveAlert {
            alert_id: 12,
            action: AlertAction::Quarantine,
        },
        Request::ListQuarantine,
        Request::QuarantinePath {
            path: "/tmp/x".into(),
        },
        Request::Restore {
            entry_id: "e".into(),
            allow: true,
        },
        Request::DeleteQuarantined {
            entry_id: "e".into(),
        },
        Request::ReportFalsePositive {
            sha256: "a".repeat(64),
            path: Some("/tmp/x".into()),
            note: None,
        },
        Request::ListPersistence { only_new: true },
        Request::SetPersistenceStatus {
            item_id: "0123456789abcdef".into(),
            status: PersistenceStatus::Approved,
        },
        Request::ListDevices {
            kind: Some(DeviceKind::Hid),
        },
        Request::SetDeviceTrust {
            device_id: "hid:05ac:024f:0x01100000".into(),
            trust: DeviceTrust::Blocked,
        },
        Request::UpdateNow {
            target: UpdateTarget::All,
        },
        Request::ListComponents,
        Request::InstallComponent {
            name: "lulu".into(),
        },
        Request::SetComponentAutoUpdate {
            name: "lulu".into(),
            auto_update: false,
        },
        Request::GetDns,
        Request::SetDns { enabled: true },
        Request::DnsPause { minutes: 10 },
        Request::AdblockStatus,
        Request::GetConfig,
        Request::SetConfig {
            config: Config::default(),
            base: None,
        },
        Request::SetProtection { paused_minutes: 30 },
        Request::WeeklyReport { week_offset: 1 },
        Request::RetroHunt { days: 30 },
        Request::SpywareScan,
        Request::Posture { refresh: true },
        Request::Subscribe,
        Request::VpnStatus,
        Request::VpnConnect,
        Request::VpnDisconnect,
        Request::VpnImportProfile {
            profile: "trojan://pw@203.0.113.9:443#Paris".into(),
        },
        Request::VpnRemoveProfile,
        Request::VpnLeakTest,
        Request::VpnListServices,
        Request::ListNetworks,
        Request::SetNetworkTrust {
            network_id: "gw:00:24:d4:a1:b2:c3".into(),
            trusted: true,
        },
        Request::SetNetworkTrust {
            network_id: "gw:00:24:d4:a1:b2:c3".into(),
            trusted: false,
        },
        Request::GuardStatus,
        Request::ListSnapshots,
        Request::CreateSnapshot,
        Request::RestoreFromSnapshot {
            snapshot: "com.apple.TimeMachine.2026-10-29-120000.local".into(),
            path: "/Users/q/Documents/budget.xlsx".into(),
        },
        Request::PrivacyGetProfile { reveal: false },
        Request::PrivacyGetProfile { reveal: true },
        Request::PrivacySetProfile {
            profile: IdentityProfile {
                full_name: "Camille Martin".into(),
                emails: vec!["c.m@example.com".into()],
                country: "FR".into(),
                ..Default::default()
            },
        },
        Request::PrivacyListBrokers,
        Request::PrivacyListRequests,
        Request::PrivacySummary,
        Request::PrivacyStartRemoval { broker_ids: None },
        Request::PrivacyStartRemoval {
            broker_ids: Some(vec!["acxiom".into()]),
        },
        Request::PrivacyUpdateRequest {
            request_id: "r".into(),
            status: RemovalStatus::Completed,
            note: Some("confirmé".into()),
        },
        Request::PrivacyDraft {
            request_id: "r".into(),
        },
        Request::PrivacyComplaint {
            request_id: "r".into(),
        },
        Request::MailAgentStatus,
        Request::MailAgentRun,
        Request::MailAgentRunNow,
        Request::BreachList,
        Request::BreachCheckNow,
        Request::BreachSetHandled {
            email: "c.m@example.com".into(),
            breach: "ExampleShop".into(),
            handled: true,
        },
        Request::VisibilityReport,
        Request::AliasList,
        Request::AliasCreate {
            label: "boutique".into(),
        },
        Request::ResolveAlert {
            alert_id: 31,
            action: AlertAction::KillProcess,
        },
        Request::ResolveAlert {
            alert_id: 31,
            action: AlertAction::ResumeProcess,
        },
        // ----- Intelligence -----
        Request::IntelStatus,
        Request::IntelScoreDomain {
            domain: "paypa1-login.xyz".into(),
        },
        Request::IntelAllowDomain {
            domain: "example.org".into(),
        },
        Request::IntelMarkNormal {
            anomaly_id: "00ff00ff00ff00ff".into(),
        },
        Request::IntelResetBaseline,
        Request::ResolveAlert {
            alert_id: 41,
            action: AlertAction::AllowDomain,
        },
        Request::ResolveAlert {
            alert_id: 42,
            action: AlertAction::MarkNormal,
        },
        // ----- Local network & permissions audit -----
        Request::LanStatus { network_id: None },
        Request::LanStatus {
            network_id: Some("gw:00:24:d4:a1:b2:c3".into()),
        },
        Request::LanScan { active: None },
        Request::LanScan { active: Some(true) },
        Request::LanSetDevice {
            network_id: "gw:00:24:d4:a1:b2:c3".into(),
            mac: "3a:5f:12:9c:7e:01".into(),
            name: Some("iPhone de Camille".into()),
            trusted: Some(true),
        },
        Request::LanSetDevice {
            network_id: "gw:00:24:d4:a1:b2:c3".into(),
            mac: "3a:5f:12:9c:7e:01".into(),
            name: Some(String::new()),
            trusted: None,
        },
        Request::LanForgetDevice {
            network_id: "gw:00:24:d4:a1:b2:c3".into(),
            mac: "3a:5f:12:9c:7e:01".into(),
        },
        Request::LanPorts {
            mac: "3a:5f:12:9c:7e:01".into(),
        },
        Request::PermissionsAudit { refresh: true },
        Request::ResolveAlert {
            alert_id: 32,
            action: AlertAction::TrustLanDevice,
        },
        // ----- Travel mode -----
        Request::TravelStatus,
        Request::TravelEnable,
        Request::TravelDisable,
        Request::ResolveAlert {
            alert_id: 40,
            action: AlertAction::EnableTravelMode,
        },
        // ----- Activity report -----
        Request::Report {
            period: ReportPeriod::Month,
            offset: 1,
            from: None,
            to: None,
        },
        Request::Report {
            period: ReportPeriod::Custom,
            offset: 0,
            from: Some("2026-10-01".into()),
            to: Some("2026-10-15".into()),
        },
        // ----- Alert report -----
        Request::ExportAlerts {
            format: AlertExportFormat::Csv,
            from: Some("2026-11-01".into()),
            to: Some("2026-11-21".into()),
            include_resolved: true,
            min_severity: Some(Severity::High),
            lang: Some("en".into()),
        },
        Request::ExportAlerts {
            format: AlertExportFormat::Html,
            from: None,
            to: None,
            include_resolved: false,
            min_severity: None,
            lang: None,
        },
        // ----- Secure deletion -----
        Request::PurgeSnapshots {
            since: 1_792_900_000,
        },
        // ----- Full scan -----
        Request::FullScan {
            use_clamav: None,
            external_volumes: None,
        },
        Request::FullScan {
            use_clamav: Some(true),
            external_volumes: Some(false),
        },
        // ----- iPhone check -----
        Request::IphoneBackups,
        Request::IphoneCheck {
            backup_id: "00008110-001A2B3C4D5E801E".into(),
            password: Some("pw".into()),
        },
        Request::IphoneCheck {
            backup_id: "00008110-001A2B3C4D5E801E".into(),
            password: None,
        },
        // ----- Web forms -----
        Request::PrivacyFormPlan {
            request_id: "r".into(),
        },
        Request::PrivacyFormResult {
            result: FormResult {
                request_id: "r".into(),
                recipe_hash: "ab".repeat(32),
                submitted: true,
                confirmed_by_user: true,
                final_url: "https://optout.acme.example/merci".into(),
                success_text_seen: true,
                tls_sha256: "cd".repeat(32),
                error: None,
                screenshots: vec!["form-r-before.png".into(), "form-r-after.png".into()],
            },
        },
        Request::PrivacyFormsSettings,
        Request::PrivacySetFormsSettings {
            enabled: true,
            allowed: [(
                "acme".to_string(),
                [DataClass::Phone, DataClass::Address].into(),
            )]
            .into(),
        },
        Request::PrivacySetFormsSettings {
            enabled: false,
            allowed: BTreeMap::new(),
        },
        Request::PrivacyFormsResume,
        // ----- Mac identity traces -----
        Request::IdentityStatus,
        Request::IdentityMask {
            quiet_bonjour: true,
        },
        Request::IdentityRestore,
        // ----- High-risk mode -----
        Request::HighRiskEnable,
    ];
    // Which commands need administrator approval (`auth` or root), same order/ids as requests.jsonl.
    let admin: Vec<String> = reqs
        .iter()
        .enumerate()
        .map(|(i, r)| {
            format!(
                "{{\"id\":{},\"requires_admin\":{}}}",
                i + 1,
                r.requires_admin()
            )
        })
        .collect();
    std::fs::write(dir.join("requires_admin.jsonl"), admin.join("\n") + "\n")?;
    let lines: Vec<String> = reqs
        .into_iter()
        .enumerate()
        .map(|(i, request)| {
            serde_json::to_string(&RequestEnvelope {
                id: i as u64 + 1,
                auth: None,
                request,
            })
        })
        .collect::<Result<_, _>>()?;
    std::fs::write(dir.join("requests.jsonl"), lines.join("\n") + "\n")?;
    println!("fixtures written to {}", dir.display());
    Ok(())
}
