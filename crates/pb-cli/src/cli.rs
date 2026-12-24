//! Command-line definition (clap derive, French help).

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// `parabellum` — client of the parabellumd daemon.
#[derive(Debug, Parser)]
#[command(
    name = "parabellum",
    version,
    about = "Client en ligne de commande de Parabellum, l'antivirus open source pour macOS",
    propagate_version = true
)]
pub struct Cli {
    /// Sortie JSON brute (données renvoyées par le daemon) au lieu des tableaux.
    #[arg(long, global = true)]
    pub json: bool,
    /// Socket du daemon (défaut : $PARABELLUM_SOCKET, sinon /var/run/parabellum.sock).
    #[arg(long, global = true, value_name = "CHEMIN")]
    pub socket: Option<PathBuf>,
    /// Délai maximal d'une requête, en secondes.
    #[arg(long, global = true, value_name = "SECONDES", default_value_t = 25)]
    pub timeout: u64,
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Parse an argument vector (first item = program name) without exiting on error.
    pub fn try_parse_args<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        <Self as Parser>::try_parse_from(args)
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// État de la protection.
    Status,
    /// Analyser des fichiers ou dossiers (code de sortie 1 si des menaces sont trouvées).
    Scan(ScanArgs),
    /// Analyses récentes.
    Jobs {
        /// Nombre maximal d'analyses affichées.
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Détail d'une analyse.
    Job {
        /// Identifiant de l'analyse.
        id: String,
    },
    /// Annuler une analyse en cours ou en attente.
    Cancel {
        /// Identifiant de l'analyse.
        id: String,
    },
    /// Alertes (ouvertes par défaut).
    Alerts {
        /// Inclure les alertes résolues.
        #[arg(long)]
        all: bool,
        /// Nombre maximal d'alertes.
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Exporter un rapport complet des alertes (HTML, CSV, JSON ou Markdown). Par défaut toutes les
    /// alertes, ouvertes, vues et résolues.
    ExportAlerts {
        /// Format du rapport.
        #[arg(long, value_enum, default_value_t = ExportFormatArg::Html)]
        format: ExportFormatArg,
        /// Fichier de sortie (`-` : sortie standard). Défaut : nom proposé par Parabellum, dossier courant.
        #[arg(short, long, value_name = "FICHIER")]
        output: Option<std::path::PathBuf>,
        /// Premier jour inclus (AAAA-MM-JJ).
        #[arg(long, value_name = "AAAA-MM-JJ")]
        from: Option<String>,
        /// Dernier jour inclus (AAAA-MM-JJ).
        #[arg(long, value_name = "AAAA-MM-JJ")]
        to: Option<String>,
        /// Seulement les alertes ouvertes.
        #[arg(long)]
        open_only: bool,
        /// Gravité minimale (info, low, medium, high, critical).
        #[arg(long, value_name = "GRAVITÉ")]
        min_severity: Option<String>,
        /// Langue du rapport (fr, en).
        #[arg(long, default_value = "fr")]
        lang: String,
    },
    /// Appliquer une action à une alerte (acknowledge, quarantine, allow, restore, trust-device,
    /// block-device, approve-persistence, remove-persistence, report-false-positive, kill-process,
    /// resume-process, trust-network, dismiss).
    Resolve {
        /// Numéro de l'alerte (négatif si elle n'a pas pu être enregistrée dans la base).
        #[arg(allow_negative_numbers = true)]
        alert_id: i64,
        /// Action à appliquer.
        action: String,
    },
    /// Quarantaine : lister (défaut), ajouter, restaurer, supprimer.
    Quarantine {
        #[command(subcommand)]
        action: Option<QuarantineCmd>,
    },
    /// Signaler un faux positif (l'empreinte est ajoutée à la liste d'autorisation locale).
    Fp {
        /// SHA-256 du fichier.
        sha256: String,
        /// Chemin du fichier concerné.
        #[arg(long)]
        path: Option<String>,
        /// Remarque libre.
        #[arg(long)]
        note: Option<String>,
    },
    /// Éléments de persistance (LaunchAgents, LaunchDaemons, éléments d'ouverture…).
    #[command(args_conflicts_with_subcommands = true)]
    Persistence {
        /// Seulement les nouveaux éléments (non approuvés).
        #[arg(long)]
        new: bool,
        #[command(subcommand)]
        action: Option<PersistenceCmd>,
    },
    /// Périphériques connus.
    #[command(args_conflicts_with_subcommands = true)]
    Devices {
        /// Filtrer par type (volume, hid, usb, bluetooth, network-interface, thunderbolt, wifi-network).
        #[arg(long)]
        kind: Option<String>,
        #[command(subcommand)]
        action: Option<DevicesCmd>,
    },
    /// Lancer une mise à jour (base, composants, application ou tout).
    Update {
        /// Cible de la mise à jour.
        #[arg(value_enum, default_value_t = UpdateArg::All)]
        target: UpdateArg,
        /// Ne pas attendre la fin.
        #[arg(long)]
        no_wait: bool,
    },
    /// Composants tiers (ClamAV, osquery, dnscrypt-proxy, LuLu…).
    Components {
        #[command(subcommand)]
        action: Option<ComponentsCmd>,
    },
    /// Blocage DNS global : activer, désactiver, état.
    Dns {
        #[arg(value_enum, default_value_t = DnsAction::Status)]
        state: DnsAction,
        /// `pause` : durée en minutes (1 à 1440).
        #[arg(long, default_value_t = 10)]
        minutes: u32,
    },
    /// État du blocage des publicités (uBlock Origin Lite + DNS).
    Adblock,
    /// Configuration (TOML).
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Mettre en pause la protection temps réel.
    Pause {
        /// Durée en minutes.
        minutes: u32,
    },
    /// Reprendre la protection temps réel.
    Resume,
    /// Rapport d'activité : semaine (défaut), mois ou période personnalisée.
    Report {
        /// 0 = semaine en cours, 1 = semaine dernière…
        #[arg(long, default_value_t = 0)]
        week: u32,
        /// Rapport mensuel : 0 = mois en cours, 1 = mois dernier…
        #[arg(long, conflicts_with_all = ["from", "to"])]
        month: Option<u32>,
        /// Début de la période personnalisée (AAAA-MM-JJ).
        #[arg(long, requires = "to")]
        from: Option<String>,
        /// Fin de la période personnalisée, incluse (AAAA-MM-JJ).
        #[arg(long, requires = "from")]
        to: Option<String>,
    },
    /// Rapport du jour : dernier (défaut), d'une date, liste des 30 derniers jours, ou générer maintenant.
    DailyReport {
        /// Date AAAA-MM-JJ.
        #[arg(long, conflicts_with_all = ["list", "generate"])]
        date: Option<String>,
        /// Lister les rapports gardés.
        #[arg(long, conflicts_with = "generate")]
        list: bool,
        /// Construire le rapport du jour maintenant.
        #[arg(long)]
        generate: bool,
    },
    /// Ré-analyser les fichiers vus récemment avec la base actuelle.
    RetroHunt {
        /// Fenêtre en jours.
        #[arg(long, default_value_t = 30)]
        days: u32,
    },
    /// Analyse complète du Mac : tout le disque de démarrage sauf le volume système scellé d'Apple, sans
    /// télécharger les fichiers iCloud non présents (sudo). Une seule à la fois.
    FullScan {
        /// Utiliser ClamAV (beaucoup plus lent sur un disque entier).
        #[arg(long, conflicts_with = "no_clamav")]
        clamav: bool,
        /// Ne pas utiliser ClamAV.
        #[arg(long)]
        no_clamav: bool,
        /// Inclure les volumes externes montés (jamais les sauvegardes Time Machine ni les partages).
        #[arg(long, conflicts_with = "no_external")]
        external: bool,
        /// Ne pas inclure les volumes externes.
        #[arg(long)]
        no_external: bool,
        /// Rendre la main tout de suite (suivi : parabellum job <id>).
        #[arg(long)]
        no_wait: bool,
    },
    /// Rechercher des traces de logiciels espions (Pegasus, Predator, Graphite…) avec Zero Breach Toolkit.
    SpywareScan {
        /// Rendre la main tout de suite (suivi : parabellum job <id>).
        #[arg(long)]
        no_wait: bool,
    },
    /// Analyser une sauvegarde d'iPhone faite sur ce Mac avec MVT (Amnesty International).
    Iphone {
        #[command(subcommand)]
        action: IphoneCmd,
    },
    /// Réglages de sécurité de macOS (SIP, Gatekeeper, FileVault, coupe-feu…).
    Posture {
        /// Refaire les vérifications maintenant.
        #[arg(long)]
        refresh: bool,
    },
    /// VPN (sing-box ou VPN de macOS), kill switch, tests de fuite, réseaux de confiance.
    Vpn {
        #[command(subcommand)]
        action: Option<VpnCmd>,
    },
    /// Garde comportementale (voleurs de données, rançongiciels) et instantanés APFS.
    Guard {
        #[command(subcommand)]
        action: Option<GuardCmd>,
    },
    /// Vie privée : demandes RGPD aux courtiers en données, fuites, alias, mots de passe, métadonnées.
    Privacy {
        #[command(subcommand)]
        action: PrivacyCmd,
    },
    /// Intelligence : modèle de domaines (hameçonnage) et anomalies de comportement.
    Intel {
        #[command(subcommand)]
        action: Option<IntelCmd>,
    },
    /// Afficher les événements du daemon en continu (Ctrl-C pour quitter).
    Watch,
    /// Vérifier que le daemon répond.
    Ping,
    // --- Coffre & effacement sûr (local, as the user) ---
    /// Coffre chiffré (image APFS chiffrée AES-256) et effacement sûr, sans sudo. Les mots de passe
    /// sont lus sur l'entrée standard (ou demandés sans écho).
    Vault(crate::vault::command::VaultArgs),
    // ----- Local network & permissions audit -----
    /// Appareils du réseau local (inventaire, analyse, appareils connus).
    Lan {
        #[command(subcommand)]
        action: Option<LanCmd>,
    },
    /// Permissions de confidentialité (TCC) et extensions de navigateur.
    Permissions {
        #[command(subcommand)]
        action: Option<PermissionsCmd>,
    },
    // ----- Travel mode -----
    /// Mode Voyage (Wi-Fi public) : VPN permanent + coupe-circuit, blocage DNS, coupe-feu furtif ;
    /// « off » rétablit les réglages d'avant (sudo).
    Travel {
        #[arg(value_enum, default_value_t = DnsArg::Status)]
        state: DnsArg,
    },
    // ----- High-risk mode -----
    /// Mode Haut risque (personnes visées) : le mode Voyage, plus le refus de toutes les connexions
    /// entrantes et des protections USB strictes (sudo) ; « off » rétablit les réglages d'avant (sudo).
    HighRisk {
        #[arg(value_enum, default_value_t = DnsArg::Status)]
        state: DnsArg,
    },
    // ----- Panic button -----
    /// Bouton panique : dire si le réseau est coupé ; « restore » le rétablit (sudo). La coupure se
    /// déclenche dans l'app.
    Panic {
        #[arg(value_enum, default_value_t = PanicCmd::Status)]
        action: PanicCmd,
    },
    // ----- Tor mode -----
    /// Mode Tor : faire passer les apps choisies par Tor, sans repli en direct ; « off » et « remove »
    /// demandent sudo.
    Tor {
        #[command(subcommand)]
        action: Option<TorCmd>,
    },
    // ----- Mac identity traces -----
    /// Traces du Mac sur le réseau local : nom neutre « Mac » (sudo), annonces Bonjour, type d'adresse Wi-Fi ;
    /// « off » rétablit les noms d'avant (sudo).
    Identity {
        #[command(subcommand)]
        action: Option<IdentityCmd>,
    },
    // --- Nettoyage du Mac (local, as the user) ---
    /// Nettoyage du Mac : caches, journaux, installeurs, gros fichiers, restes d'applications, corbeille.
    /// Sans sudo ; tout va à la corbeille sauf demande contraire.
    Clean(crate::clean::command::CleanArgs),
    // --- Transfert chiffré (local, as the user) ---
    /// Envoyer et recevoir des fichiers chiffrés par un lien, à travers Tor. Sans sudo ; le lien et les mots
    /// de passe sont lus sur l'entrée standard (ou demandés sans écho), jamais en argument.
    Transfer(crate::transfer::TransferArgs),
    // --- Mode Tor par application (started by the daemon) ---
    /// (Interne) Client Tor des apps choisies, lancé par le daemon.
    #[command(hide = true)]
    TorProxy(crate::tor_proxy::TorProxyArgs),
    // --- Ouverture sûre de documents (local, as the user) ---
    /// Documents suspects : en faire une copie composée seulement d'images, sans ouvrir l'original.
    /// Sans sudo.
    Document(crate::document::command::DocumentArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PanicCmd {
    Status,
    Restore,
}

// ----- Tor mode -----
#[derive(Debug, Subcommand)]
pub enum TorCmd {
    /// État, apps choisies, programmes non couverts.
    Status,
    /// Activer (et le blocage DNS, nécessaire). Internet est coupé pendant l'activation.
    On,
    /// Désactiver : les apps choisies se connectent de nouveau en direct (sudo).
    Off,
    /// Ajouter une app.
    Add {
        /// L'app, par exemple /Applications/Firefox.app.
        #[arg(value_name = "APP")]
        app: PathBuf,
    },
    /// Retirer une app (sudo).
    Remove {
        /// L'app, par exemple /Applications/Firefox.app.
        #[arg(value_name = "APP")]
        app: PathBuf,
    },
}

// ----- Mac identity traces -----
#[derive(Debug, Subcommand)]
pub enum IdentityCmd {
    /// Noms actuels, annonces Bonjour, adresses Wi-Fi et Ethernet.
    Status,
    /// Remplacer les noms du Mac par « Mac » (les noms d'avant sont enregistrés).
    On {
        /// Couper aussi les annonces Bonjour (après un redémarrage ; AirDrop et partages ne reçoivent plus).
        #[arg(long)]
        quiet_bonjour: bool,
    },
    /// Rétablir les noms et le réglage Bonjour d'avant.
    Off,
}

// ----- Local network & permissions audit -----

#[derive(Debug, Subcommand)]
pub enum IphoneCmd {
    /// Sauvegardes d'iPhone présentes sur ce Mac.
    Backups,
    /// Rechercher des traces de logiciels espions dans une sauvegarde (la plus récente par défaut).
    /// Le mot de passe d'une sauvegarde chiffrée est demandé sans écho.
    Check {
        /// Identifiant de la sauvegarde (voir `parabellum iphone backups`).
        #[arg(long)]
        backup: Option<String>,
        /// Rendre la main tout de suite (suivi : parabellum job <id>).
        #[arg(long)]
        no_wait: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum LanCmd {
    /// Appareils du réseau actuel (ou d'un réseau connu).
    Status {
        /// Réseau (`gw:<adresse du routeur>`).
        #[arg(long)]
        network: Option<String>,
    },
    /// Analyser le réseau actuel maintenant.
    Scan {
        /// Analyse active (balayage léger + Bonjour) même sur un réseau non fiable.
        #[arg(long, conflicts_with = "passive")]
        active: bool,
        /// Lire seulement les caches système (aucun paquet envoyé).
        #[arg(long)]
        passive: bool,
    },
    /// Ports TCP ouverts d'un appareil (20 ports courants).
    Ports {
        /// Adresse matérielle (aa:bb:cc:dd:ee:ff).
        mac: String,
    },
    /// Nommer un appareil (nom vide = effacer).
    Rename {
        network: String,
        mac: String,
        name: String,
    },
    /// « Je connais cet appareil » (administrateur).
    Trust { network: String, mac: String },
    /// Ne plus considérer l'appareil comme connu.
    Untrust { network: String, mac: String },
    /// Oublier un appareil (signalé comme nouveau s'il revient).
    Forget { network: String, mac: String },
}

#[derive(Debug, Subcommand)]
pub enum PermissionsCmd {
    /// Permissions accordées aux apps (bases TCC du système et de l'utilisateur, via le daemon).
    Audit {
        /// Refaire l'audit maintenant.
        #[arg(long)]
        refresh: bool,
    },
    /// Extensions des navigateurs (Chrome, Brave, Edge, Arc, Chromium, Vivaldi, Firefox, Safari).
    Extensions,
    /// Retirer une permission à une app (tccutil reset, en tant qu'utilisateur).
    Reset {
        /// Service (`Camera`, `Microphone`, `ScreenCapture`, `Accessibility`… ou `kTCCService…`).
        service: String,
        /// Identifiant de l'app (com.exemple.app).
        bundle_id: String,
    },
    /// (Interne) Résoudre des identifiants d'apps ou chemins : nom, emplacement, signature.
    #[command(hide = true)]
    Resolve {
        #[arg(required = true)]
        clients: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Fichiers ou dossiers à analyser.
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Forcer ClamAV pour cette analyse.
    #[arg(long, conflicts_with = "no_clamav")]
    pub clamav: bool,
    /// Ne pas utiliser ClamAV pour cette analyse.
    #[arg(long)]
    pub no_clamav: bool,
    /// Ne pas parcourir les sous-dossiers.
    #[arg(long)]
    pub no_recursive: bool,
    /// Rendre la main immédiatement (afficher seulement l'identifiant).
    #[arg(long)]
    pub no_wait: bool,
    /// Seulement relever les verdicts : ni quarantaine, ni alerte, ni action (bancs d'essai, audit de
    /// faux positifs sur des apps installées).
    #[arg(long)]
    pub report_only: bool,
}

#[derive(Debug, Subcommand)]
pub enum QuarantineCmd {
    /// Lister les fichiers en quarantaine.
    List,
    /// Mettre un fichier en quarantaine.
    Add {
        /// Fichier à isoler.
        path: PathBuf,
    },
    /// Restaurer un fichier.
    Restore {
        /// Identifiant de l'entrée.
        id: String,
        /// Autoriser aussi ce fichier à l'avenir.
        #[arg(long)]
        allow: bool,
    },
    /// Supprimer définitivement un fichier en quarantaine.
    Delete {
        /// Identifiant de l'entrée.
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PersistenceCmd {
    /// Approuver (conserver) un élément.
    Approve {
        /// Identifiant de l'élément.
        id: String,
    },
    /// Retirer un élément (déchargement + quarantaine du plist et du programme).
    Remove {
        /// Identifiant de l'élément.
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DevicesCmd {
    /// Faire confiance à un périphérique.
    Trust {
        /// Identifiant du périphérique.
        id: String,
    },
    /// Bloquer un périphérique.
    Block {
        /// Identifiant du périphérique.
        id: String,
    },
    /// Oublier la décision (retour à « inconnu »).
    Forget {
        /// Identifiant du périphérique.
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ComponentsCmd {
    /// Lister les composants (défaut).
    List,
    /// Installer ou réinstaller un composant.
    Install {
        /// Nom du composant (clamav, osquery, dnscrypt-proxy…).
        name: String,
    },
    /// Activer / désactiver la mise à jour automatique d'un composant.
    Auto {
        /// Nom du composant.
        name: String,
        #[arg(value_enum)]
        state: OnOff,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Afficher la configuration (TOML).
    Get,
    /// Remplacer la configuration par un fichier TOML (validé).
    Set {
        /// Fichier TOML.
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum VpnCmd {
    /// État du VPN, du kill switch et du réseau (défaut).
    Status,
    /// Se connecter maintenant.
    Connect,
    /// Se déconnecter (jusqu'au prochain changement de réseau ; sudo si le mode l'exige).
    Disconnect,
    /// Importer le profil sing-box : lien (ss://, vless://, vmess://, trojan://, hysteria2://, tuic://,
    /// wireguard://), fichier WireGuard .conf, ou « - » pour lire l'entrée standard (sudo).
    Import {
        /// Lien, chemin de fichier ou « - ».
        source: String,
    },
    /// Oublier le profil importé (sudo).
    Remove,
    /// Lancer un test de fuite (IP publique, IPv6, DNS, kill switch).
    LeakTest,
    /// VPN configurés dans macOS (pour le mode « externe » : Shadowrocket, WireGuard…).
    Services,
    /// Réseaux rencontrés.
    Networks,
    /// Faire confiance à un réseau (gw:<MAC du routeur>) : pas de VPN forcé dessus (sudo).
    Trust {
        /// Identifiant du réseau (parabellum vpn networks).
        id: String,
    },
    /// Ne plus faire confiance à un réseau.
    Untrust {
        /// Identifiant du réseau.
        id: String,
    },
    /// Quand le VPN doit être actif (sudo).
    Mode {
        #[arg(value_enum)]
        mode: VpnModeArg,
    },
    /// Moteur : sing-box géré par Parabellum, ou un VPN déjà configuré dans macOS (sudo).
    Backend {
        #[arg(value_enum)]
        backend: VpnBackendArg,
        /// Nom du service macOS (mode externe), ex. Shadowrocket.
        #[arg(long)]
        service: Option<String>,
        /// Adresses des serveurs à laisser passer par le kill switch (mode externe).
        #[arg(long = "server", value_name = "HÔTE_OU_IP")]
        servers: Vec<String>,
    },
    /// Kill switch : bloquer tout le trafic hors du tunnel quand le VPN doit être actif (sudo).
    KillSwitch {
        #[arg(value_enum)]
        state: OnOff,
    },
    /// Clés VPN : une clé USB qui fait d'un autre ordinateur la sortie Internet du Mac, ou le fait
    /// naviguer à travers le Mac (sudo).
    Key {
        #[command(subcommand)]
        action: Option<VpnKeyCmd>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VpnKeyCmd {
    /// Clés existantes et leur état (défaut, sudo).
    List,
    /// Créer une clé et l'écrire sur un support (sudo). Le code n'est affiché qu'une fois.
    ///
    /// Sans option : clé de sortie, l'ordinateur où on la branche devient la sortie Internet du Mac.
    /// Avec --guest : clé invité, cet ordinateur navigue à travers le Mac et son trafic sort en votre nom.
    Create {
        /// Nom de la clé (reste sur ce Mac).
        #[arg(value_name = "NOM")]
        label: String,
        /// Dossier de destination, par exemple /Volumes/MACLE.
        #[arg(long = "to", value_name = "DOSSIER")]
        to: PathBuf,
        /// Adresse où l'autre ordinateur joint ce Mac (répétable ; défaut : adresse du domicile).
        #[arg(long = "address", value_name = "HÔTE[:PORT]")]
        addresses: Vec<String>,
        /// Durée de validité en jours (défaut 1 à usage unique, 90 sinon ; au plus 365).
        #[arg(long, value_name = "N")]
        days: Option<u32>,
        /// Clé invité, à usage unique : navigation à travers le Mac, sans accès au Mac ni au réseau local.
        /// Le trafic de l'invité sort au nom du propriétaire du Mac.
        #[arg(long)]
        guest: bool,
        /// Usage unique : la première connexion réussie consomme la clé.
        #[arg(long)]
        once: bool,
    },
    /// Utiliser une clé comme sortie du VPN (sudo ; pas une clé invité).
    Use {
        /// Identifiant de la clé (parabellum vpn key).
        id: String,
    },
    /// Ne plus utiliser de clé comme sortie (sudo).
    Off,
    /// Révoquer une clé : elle est refusée et sa connexion coupée (sudo).
    Revoke {
        /// Identifiant de la clé.
        id: String,
    },
}

/// `export-alerts --format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormatArg {
    Html,
    Csv,
    Json,
    #[value(alias = "md")]
    Markdown,
}

impl From<ExportFormatArg> for pb_core::model::AlertExportFormat {
    fn from(f: ExportFormatArg) -> Self {
        match f {
            ExportFormatArg::Html => Self::Html,
            ExportFormatArg::Csv => Self::Csv,
            ExportFormatArg::Json => Self::Json,
            ExportFormatArg::Markdown => Self::Markdown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VpnModeArg {
    /// Jamais automatiquement.
    Off,
    /// Toujours.
    Always,
    /// Sur les réseaux non approuvés.
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VpnBackendArg {
    SingBox,
    External,
}

#[derive(Debug, Subcommand)]
pub enum GuardCmd {
    /// État de la garde (défaut).
    Status,
    /// Instantanés APFS locaux.
    Snapshots,
    /// Créer un instantané maintenant.
    Snapshot,
    /// Restaurer un fichier ou dossier depuis un instantané dans ~/Parabellum-Restauration (sudo).
    Restore {
        /// Nom de l'instantané (parabellum guard snapshots).
        snapshot: String,
        /// Fichier ou dossier de votre dossier personnel.
        path: PathBuf,
    },
}

// ----- Intelligence -----
#[derive(Debug, Subcommand)]
pub enum IntelCmd {
    /// État des modèles, apprentissage, anomalies et domaines signalés (défaut).
    Status,
    /// Évaluer un nom de domaine avec le modèle (rien n'est enregistré).
    Score { domain: String },
    /// Ne plus jamais signaler ni bloquer ce domaine (sudo).
    AllowDomain { domain: String },
    /// « C'est normal » : ajouter une anomalie à la référence (sudo).
    MarkNormal { anomaly_id: String },
    /// Oublier la référence comportementale et recommencer l'apprentissage (sudo).
    ResetBaseline,
}

#[derive(Debug, Subcommand)]
pub enum PrivacyCmd {
    /// Identité utilisée pour les demandes RGPD.
    Profile {
        #[command(subcommand)]
        action: Option<ProfileCmd>,
    },
    /// Courtiers en données de vos régions.
    Brokers,
    /// Demandes d'effacement et leur suivi.
    Requests,
    /// Lancer (ou compléter) la campagne d'effacement (sudo).
    Start {
        /// Seulement ces courtiers (identifiants).
        #[arg(long = "broker", value_name = "ID")]
        brokers: Vec<String>,
    },
    /// Noter l'issue d'une demande (sent, completed, refused, needs-form…).
    Mark {
        /// Identifiant de la demande.
        id: String,
        /// Nouveau statut.
        status: String,
        /// Remarque.
        #[arg(long)]
        note: Option<String>,
    },
    /// Écrire les e-mails à envoyer (.eml) dans un dossier (mode brouillons ; sudo).
    Drafts {
        /// Dossier de sortie.
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// Seulement cette demande.
        #[arg(long)]
        id: Option<String>,
    },
    /// Texte de plainte CNIL pour une demande restée sans réponse (sudo).
    Complaint {
        /// Identifiant de la demande.
        id: String,
    },
    /// Agent local qui lit les réponses des organismes (boîte IMAP dédiée) quand le Mac est inactif.
    Agent {
        #[command(subcommand)]
        action: Option<AgentCmd>,
    },
    /// Écrire les notes Obsidian de la campagne (tableau de bord, une note par organisme) dans
    /// `mail_agent.notes_dir` ou `--dir`, avec tes droits (jamais en sudo).
    Notes {
        /// Dossier (sinon le réglage `mail_agent.notes_dir`).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Ce qu'on peut trouver sur vous en ligne : quoi régler en premier, puis le score. Aucune recherche
    /// n'est lancée : seul ce que Parabellum sait déjà est lu.
    Visibility,
    /// Fuites de données connues pour vos adresses.
    Breaches {
        /// Vérifier maintenant.
        #[arg(long, conflicts_with_all = ["done", "undo"])]
        check: bool,
        /// Noter cette fuite comme réglée (mot de passe changé partout, ou compte fermé).
        #[arg(
            long,
            value_name = "FUITE",
            requires = "email",
            conflicts_with = "undo"
        )]
        done: Option<String>,
        /// Annuler `--done`.
        #[arg(long, value_name = "FUITE", requires = "email")]
        undo: Option<String>,
        /// Adresse concernée par `--done` ou `--undo`.
        #[arg(long)]
        email: Option<String>,
    },
    /// Alias e-mail (addy.io / SimpleLogin).
    Alias {
        #[command(subcommand)]
        action: Option<AliasCmd>,
    },
    /// Vérifier un mot de passe (saisi sans écho) ou un export CSV de mots de passe avec Pwned Passwords
    /// (k-anonymat : seuls 5 caractères de l'empreinte SHA-1 quittent le Mac).
    PasswordCheck {
        /// Export CSV (Chrome, Safari, Firefox, Bitwarden…). Supprimez-le après usage.
        #[arg(long)]
        csv: Option<PathBuf>,
    },
    /// Retirer les métadonnées (GPS, EXIF, auteur…) : copie « .clean » à côté de l'original.
    Clean {
        /// Fichiers à nettoyer.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Remplacer l'original au lieu d'écrire une copie.
        #[arg(long)]
        in_place: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum AgentCmd {
    /// État, dernière passe et réponses lues (défaut).
    Status,
    /// Passer au prochain moment d'inactivité sans attendre l'intervalle (--now : tout de suite).
    Run {
        /// Lancer immédiatement, même pendant que le Mac est utilisé ou sur batterie.
        #[arg(long)]
        now: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfileCmd {
    /// Afficher (masqué ; --reveal avec sudo).
    Show {
        #[arg(long)]
        reveal: bool,
    },
    /// Remplacer par un fichier TOML ou JSON (full_name, emails, phones, postal_address,
    /// previous_addresses, birth_date, country) (sudo).
    Set { file: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum AliasCmd {
    /// Lister (défaut).
    List,
    /// Créer un alias pour un site.
    New {
        /// À quoi il sert (nom du site).
        label: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdateArg {
    Db,
    Components,
    App,
    All,
}

impl From<UpdateArg> for pb_core::model::UpdateTarget {
    fn from(u: UpdateArg) -> Self {
        use pb_core::model::UpdateTarget as T;
        match u {
            UpdateArg::Db => T::Db,
            UpdateArg::Components => T::Components,
            UpdateArg::App => T::App,
            UpdateArg::All => T::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DnsArg {
    On,
    Off,
    Status,
}

/// `parabellum dns …`
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DnsAction {
    On,
    Off,
    Status,
    /// Pause du filtrage DNS (`--minutes`, 10 par défaut), sans changer la configuration.
    Pause,
    /// Reprise immédiate après une pause.
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnOff {
    On,
    Off,
}

/// Parse a snake_case enum of pb-core from user input (`-` accepted for `_`).
pub fn parse_wire_enum<T: serde::de::DeserializeOwned>(s: &str) -> Option<T> {
    let norm = s.trim().to_ascii_lowercase().replace('-', "_");
    serde_json::from_value(serde_json::Value::String(norm)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use pb_core::model::{AlertAction, DeviceKind};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("parabellum").chain(args.iter().copied()))
    }

    #[test]
    fn definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_args() {
        let c = parse(&["scan", "/a", "/b", "--clamav", "--no-wait"]).unwrap();
        match c.command {
            Command::Scan(s) => {
                assert_eq!(s.paths.len(), 2);
                assert!(s.clamav && s.no_wait && !s.no_clamav);
            }
            _ => panic!(),
        }
        assert!(parse(&["scan"]).is_err());
        assert!(parse(&["scan", "/a", "--clamav", "--no-clamav"]).is_err());
    }

    #[test]
    fn global_flags_anywhere() {
        let c = parse(&["alerts", "--all", "--json", "--limit", "5"]).unwrap();
        assert!(c.json);
        assert!(matches!(
            c.command,
            Command::Alerts {
                all: true,
                limit: 5
            }
        ));
        let c = parse(&["--socket", "/tmp/s", "--timeout", "3", "ping"]).unwrap();
        assert_eq!(c.socket.unwrap(), PathBuf::from("/tmp/s"));
        assert_eq!(c.timeout, 3);
    }

    /// Alerts kept in memory while the database refuses writes have negative ids.
    #[test]
    fn resolve_accepts_negative_ids() {
        assert!(matches!(
            parse(&["resolve", "-3", "acknowledge"]).unwrap().command,
            Command::Resolve { alert_id: -3, action } if action == "acknowledge"
        ));
    }

    #[test]
    fn nested_commands() {
        assert!(matches!(
            parse(&["quarantine"]).unwrap().command,
            Command::Quarantine { action: None }
        ));
        assert!(matches!(
            parse(&["quarantine", "restore", "x", "--allow"])
                .unwrap()
                .command,
            Command::Quarantine {
                action: Some(QuarantineCmd::Restore { allow: true, .. })
            }
        ));
        assert!(matches!(
            parse(&["persistence", "--new"]).unwrap().command,
            Command::Persistence {
                new: true,
                action: None
            }
        ));
        assert!(matches!(
            parse(&["persistence", "remove", "abc"]).unwrap().command,
            Command::Persistence {
                action: Some(PersistenceCmd::Remove { .. }),
                ..
            }
        ));
        assert!(matches!(
            parse(&["devices", "--kind", "hid"]).unwrap().command,
            Command::Devices {
                kind: Some(_),
                action: None
            }
        ));
        assert!(matches!(
            parse(&["devices", "forget", "vol:1"]).unwrap().command,
            Command::Devices {
                action: Some(DevicesCmd::Forget { .. }),
                ..
            }
        ));
        assert!(matches!(
            parse(&["update"]).unwrap().command,
            Command::Update {
                target: UpdateArg::All,
                no_wait: false
            }
        ));
        assert!(matches!(
            parse(&["update", "db", "--no-wait"]).unwrap().command,
            Command::Update {
                target: UpdateArg::Db,
                no_wait: true
            }
        ));
        assert!(matches!(
            parse(&["full-scan", "--external", "--no-clamav"])
                .unwrap()
                .command,
            Command::FullScan {
                clamav: false,
                no_clamav: true,
                external: true,
                no_external: false,
                no_wait: false
            }
        ));
        assert!(parse(&["full-scan", "--clamav", "--no-clamav"]).is_err());
        assert!(matches!(
            parse(&[
                "export-alerts",
                "--format",
                "md",
                "-o",
                "-",
                "--from",
                "2026-11-01",
                "--open-only"
            ])
            .unwrap()
            .command,
            Command::ExportAlerts {
                format: ExportFormatArg::Markdown,
                open_only: true,
                ..
            }
        ));
        assert!(parse(&["export-alerts", "--format", "docx"]).is_err());
        assert!(matches!(
            parse(&["spyware-scan", "--no-wait"]).unwrap().command,
            Command::SpywareScan { no_wait: true }
        ));
        assert!(matches!(
            parse(&["posture"]).unwrap().command,
            Command::Posture { refresh: false }
        ));
        assert!(matches!(
            parse(&["dns", "off"]).unwrap().command,
            Command::Dns {
                state: DnsAction::Off,
                ..
            }
        ));
        assert!(matches!(
            parse(&["dns", "pause", "--minutes", "15"]).unwrap().command,
            Command::Dns {
                state: DnsAction::Pause,
                minutes: 15
            }
        ));
        assert!(matches!(
            parse(&["dns"]).unwrap().command,
            Command::Dns {
                state: DnsAction::Status,
                ..
            }
        ));
        assert!(matches!(
            parse(&["components", "auto", "clamav", "off"])
                .unwrap()
                .command,
            Command::Components {
                action: Some(ComponentsCmd::Auto {
                    state: OnOff::Off,
                    ..
                })
            }
        ));
        assert!(matches!(
            parse(&["config", "set", "f.toml"]).unwrap().command,
            Command::Config {
                action: ConfigCmd::Set { .. }
            }
        ));
        assert!(matches!(
            parse(&["retro-hunt", "--days", "7"]).unwrap().command,
            Command::RetroHunt { days: 7 }
        ));
        assert!(matches!(
            parse(&["report", "--week", "1"]).unwrap().command,
            Command::Report { week: 1, .. }
        ));
        assert!(matches!(
            parse(&["report", "--month", "1"]).unwrap().command,
            Command::Report { month: Some(1), .. }
        ));
        assert!(parse(&["report", "--from", "2026-10-01"]).is_err());
        assert!(parse(&["report", "--month", "1", "--from", "a", "--to", "b"]).is_err());
        assert!(matches!(
            parse(&["vpn"]).unwrap().command,
            Command::Vpn { action: None }
        ));
        assert!(matches!(
            parse(&["vpn", "mode", "untrusted"]).unwrap().command,
            Command::Vpn {
                action: Some(VpnCmd::Mode {
                    mode: VpnModeArg::Untrusted
                })
            }
        ));
        assert!(matches!(
            parse(&[
                "vpn",
                "backend",
                "external",
                "--service",
                "Shadowrocket",
                "--server",
                "203.0.113.4"
            ])
            .unwrap()
            .command,
            Command::Vpn {
                action: Some(VpnCmd::Backend {
                    backend: VpnBackendArg::External,
                    ..
                })
            }
        ));
        assert!(matches!(
            parse(&["vpn", "kill-switch", "on"]).unwrap().command,
            Command::Vpn {
                action: Some(VpnCmd::KillSwitch { state: OnOff::On })
            }
        ));
        assert!(matches!(
            parse(&[
                "guard",
                "restore",
                "com.apple.TimeMachine.2026-10-29-120000.local",
                "/Users/q/a"
            ])
            .unwrap()
            .command,
            Command::Guard {
                action: Some(GuardCmd::Restore { .. })
            }
        ));
        assert!(matches!(
            parse(&["privacy", "clean", "a.jpg", "b.png", "--in-place"])
                .unwrap()
                .command,
            Command::Privacy {
                action: PrivacyCmd::Clean { in_place: true, .. }
            }
        ));
        assert!(matches!(
            parse(&["privacy", "start", "--broker", "acxiom", "--broker", "criteo"])
                .unwrap()
                .command,
            Command::Privacy {
                action: PrivacyCmd::Start { .. }
            }
        ));
        assert!(matches!(
            parse(&["intel", "score", "paypa1.com"]).unwrap().command,
            Command::Intel {
                action: Some(IntelCmd::Score { .. })
            }
        ));
        assert!(matches!(
            parse(&["intel"]).unwrap().command,
            Command::Intel { action: None }
        ));
        assert!(parse(&["privacy"]).is_err());
        assert!(parse(&["pause"]).is_err());
        assert!(parse(&["resolve", "x", "acknowledge"]).is_err());
    }

    #[test]
    fn wire_enums() {
        assert_eq!(
            parse_wire_enum::<AlertAction>("remove-persistence"),
            Some(AlertAction::RemovePersistence)
        );
        assert_eq!(
            parse_wire_enum::<AlertAction>("Acknowledge"),
            Some(AlertAction::Acknowledge)
        );
        assert_eq!(
            parse_wire_enum::<DeviceKind>("wifi-network"),
            Some(DeviceKind::WifiNetwork)
        );
        assert_eq!(parse_wire_enum::<DeviceKind>("nope"), None);
    }
}
