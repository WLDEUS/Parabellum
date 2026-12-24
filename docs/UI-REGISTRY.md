# Registre de l'interface

Généré par `python3 scripts/ui_registry.py` (ne pas éditer à la main) ; données complètes dans
`docs/ui-registry.json` (index par mot-clé + liste chaînée `prev` / `next`).
Recherche : `python3 scripts/ui_registry.py --find <mot>` ; parcours : `--walk screen:scan`.

Compteurs : action 295, ipc 108, screen 21, sheet 13, tab 19, view 196

## Écrans (ordre de la barre latérale)

| Écran | Vue racine | Fichier | Sous-vues | Feuilles | Commandes daemon |
|---|---|---|---|---|---|
| `screen:dashboard` | `view:DashboardView` | app/Sources/Parabellum/Views/DashboardView.swift:5 | 11 | IphoneCheckSheet | dailyReport, generateDailyReport, iphoneBackups, iphoneCheck, listDailyReports, posture, report, retroHunt, scan, setProtection, spywareScan, status … |
| `screen:scan` | `view:ScanView` | app/Sources/Parabellum/Views/ScanView.swift:5 | 5 | — | cancelScan, fullScan, getJob, listJobs, quarantinePath, report, reportFalsePositive, scan |
| `screen:alerts` | `view:AlertsView` | app/Sources/Parabellum/Views/AlertsView.swift:17 | 7 | AlertExportSheet | exportAlerts, listAlerts, report, resolveAlert, scan |
| `screen:quarantine` | `view:QuarantineView` | app/Sources/Parabellum/Views/QuarantineView.swift:4 | 3 | — | deleteQuarantined, report, restore, restoreFromSnapshot, scan |
| `screen:behavior` | `view:GuardView` | app/Sources/Parabellum/Views/GuardView.swift:5 | 4 | — | createSnapshot, listSnapshots, report, resolveAlert, scan |
| `screen:intelligence` | `view:IntelligenceView` | app/Sources/Parabellum/Views/IntelligenceView.swift:5 | 8 | — | intelAllowDomain, intelMarkNormal, intelResetBaseline, intelScoreDomain, intelStatus |
| `screen:network` | `view:NetworkView` | app/Sources/Parabellum/Views/NetworkView.swift:4 | 3 | — | report, scan, setDns |
| `screen:vpn` | `view:VpnView` | app/Sources/Parabellum/Views/VpnView.swift:5 | 10 | VpnImportSheet | highRiskEnable, listNetworks, posture, report, scan, setNetworkTrust, travelDisable, travelStatus, vpnConnect, vpnDisconnect, vpnImportProfile, vpnKeyCreate … |
| `screen:tor` | `view:TorView` | app/Sources/Parabellum/Views/TorView.swift:7 | 5 | — | torAddApp, torDisable, torEnable, torRemoveApp |
| `screen:lan` | `view:LanView` | app/Sources/Parabellum/Views/LanView.swift:6 | 5 | LanDeviceSheet | lanForgetDevice, lanPorts, lanScan, lanSetDevice, lanStatus |
| `screen:persistence` | `view:PersistenceView` | app/Sources/Parabellum/Views/PersistenceView.swift:4 | 3 | — | report, scan, setPersistenceStatus |
| `screen:devices` | `view:DevicesView` | app/Sources/Parabellum/Views/DevicesView.swift:4 | 3 | — | report, scan, setDeviceTrust |
| `screen:permissions` | `view:PermissionsView` | app/Sources/Parabellum/Views/PermissionsView.swift:6 | 6 | — | permissionsAudit |
| `screen:cleaning` | `view:CleaningView` | app/Sources/Parabellum/Views/CleaningView.swift:6 | 4 | — | setPersistenceStatus |
| `screen:privacy` | `view:PrivacyView` | app/Sources/Parabellum/Views/PrivacyView.swift:6 | 8 | — | aliasCreate, breachCheckNow, breachSetHandled, mailAgentRun, mailAgentRunNow, mailAgentStatus, privacyComplaint, privacyGetProfile, privacyListRequests, privacySetProfile, privacyStartRemoval, privacySummary … |
| `screen:identity` | `view:IdentityView` | app/Sources/Parabellum/Views/IdentityView.swift:7 | 6 | — | identityMask, identityRestore, identityStatus |
| `screen:vault` | `view:VaultView` | app/Sources/Parabellum/Views/VaultView.swift:7 | 15 | PasswordPromptSheet, ShredConfirmSheet, HoldersSheet, ChangePasswordSheet, DestroyVaultSheet | — |
| `screen:transfer` | `view:TransferView` | app/Sources/Parabellum/Views/TransferView.swift:8 | 2 | — | scan |
| `screen:components` | `view:ComponentsView` | app/Sources/Parabellum/Views/ComponentsView.swift:4 | 3 | — | installComponent, report, scan, setComponentAutoUpdate, updateNow |
| `screen:report` | `view:ReportView` | app/Sources/Parabellum/Views/ReportView.swift:5 | 10 | — | — |
| `screen:settings` | `view:SettingsView` | app/Sources/Parabellum/Views/SettingsView.swift:6 | 6 | — | getConfig, panicRestoreNetwork, report, scan, setConfig |

## Vues

| Id | Fichier:ligne | Parent | Sous-vues |
|---|---|---|---|
| `view:ActionsWidgetView` | app/Widget/ParabellumWidget.swift:359 | `view:ParabellumActionsWidget` | QuickAction |
| `view:AddToVaultCard` | app/Sources/Parabellum/Views/VaultView.swift:375 | `view:VaultView` | Card, VaultDropZone |
| `view:AlertDetailView` | app/Sources/Parabellum/Views/AlertsView.swift:453 | `view:AlertsView` | SeverityBadge, Pill, InfoRow |
| `view:AlertExportSheet` | app/Sources/Parabellum/Views/AlertExportSheet.swift:8 | `view:AlertsView` | — |
| `view:AlertKindsChart` | app/Sources/Parabellum/Views/ReportCharts.swift:155 | `view:ReportView` | — |
| `view:AlertRow` | app/Sources/Parabellum/Views/AlertsView.swift:422 | `view:AlertsView` | — |
| `view:AlertsView` | app/Sources/Parabellum/Views/AlertsView.swift:17 | `screen:alerts` | BulkAlertsView, AlertDetailView, RefreshButton, AlertExportSheet, AlertRow, SeverityHeader, SeverityChip |
| `view:AliasesTab` | app/Sources/Parabellum/Views/PrivacyToolsViews.swift:211 | `view:PrivacyView` | Card |
| `view:AnomaliesCard` | app/Sources/Parabellum/Views/IntelligenceView.swift:180 | `view:IntelligenceView` | Card, Pill |
| `view:BannerView` | app/Sources/Parabellum/Views/CommonViews.swift:100 | `view:MainWindowView` | — |
| `view:BaselineCard` | app/Sources/Parabellum/Views/IntelligenceView.swift:439 | `view:IntelligenceView` | Card, InfoRow |
| `view:BrandMark` | app/Sources/Parabellum/Design.swift:148 | `view:BrandWordmark` | — |
| `view:BrandWordmark` | app/Sources/Parabellum/Design.swift:166 | `view:MainWindowView` | BrandMark |
| `view:BreachRow` | app/Sources/Parabellum/Views/PrivacyToolsViews.swift:70 | `view:BreachesTab` | Pill |
| `view:BreachesTab` | app/Sources/Parabellum/Views/PrivacyToolsViews.swift:10 | `view:PrivacyView` | PasswordCheckCard, Card, DataUnavailableRow, BreachRow |
| `view:BulkAlertsView` | app/Sources/Parabellum/Views/AlertsView.swift:324 | `view:AlertsView` | Pill |
| `view:CampaignCard` | app/Sources/Parabellum/Views/PrivacyView.swift:412 | `view:RemovalTab` | Card |
| `view:Card` | app/Sources/Parabellum/Views/CommonViews.swift:129 | `view:AddToVaultCard` | — |
| `view:ChangePasswordSheet` | app/Sources/Parabellum/Views/VaultView.swift:887 | `view:VaultView` | — |
| `view:CleaningCategoryCard` | app/Sources/Parabellum/Views/CleaningView.swift:270 | `view:CleaningView` | Pill |
| `view:CleaningView` | app/Sources/Parabellum/Views/CleaningView.swift:6 | `screen:cleaning` | CleaningCategoryCard, Card, RefreshButton, StatTile |
| `view:ComplaintSheet` | app/Sources/Parabellum/Views/PrivacyView.swift:794 | `view:RequestsCard` | — |
| `view:ComponentsView` | app/Sources/Parabellum/Views/ComponentsView.swift:4 | `screen:components` | DataUnavailableView, Pill, RefreshButton |
| `view:CreateVaultCard` | app/Sources/Parabellum/Views/VaultView.swift:229 | `view:VaultView` | Card |
| `view:DailyActivityChart` | app/Sources/Parabellum/Views/ReportCharts.swift:53 | `view:ReportView` | — |
| `view:DailyReportCard` | app/Sources/Parabellum/Views/DailyReportCard.swift:26 | `view:DashboardView` | Card, DataUnavailableRow, DailyReportHistoryView |
| `view:DailyReportHistoryView` | app/Sources/Parabellum/Views/DailyReportCard.swift:131 | `view:DailyReportCard` | DataUnavailableView |
| `view:DashboardView` | app/Sources/Parabellum/Views/DashboardView.swift:5 | `screen:dashboard` | DailyReportCard, RefreshButton, Card, SeverityBadge, StatusRing, StatTile, VaultDashboardTile, TravelDashboardTile, InfoRow, QuickAction, IphoneCheckSheet |
| `view:DataUnavailableRow` | app/Sources/Parabellum/Views/CommonViews.swift:173 | `view:BreachesTab` | — |
| `view:DataUnavailableView` | app/Sources/Parabellum/Views/CommonViews.swift:158 | `view:ComponentsView` | — |
| `view:DestroyVaultSheet` | app/Sources/Parabellum/Views/VaultView.swift:936 | `view:VaultView` | — |
| `view:DetectionList` | app/Sources/Parabellum/Views/CommonViews.swift:68 | `view:FindingRow` | — |
| `view:DeviceRow` | app/Sources/Parabellum/Views/DevicesView.swift:84 | `view:DevicesView` | Pill, InfoRow |
| `view:DevicesView` | app/Sources/Parabellum/Views/DevicesView.swift:4 | `screen:devices` | DataUnavailableView, DeviceRow, RefreshButton |
| `view:DisconnectedBar` | app/Sources/Parabellum/Views/MainWindowView.swift:130 | `view:MainWindowView` | — |
| `view:DnsBlockedChart` | app/Sources/Parabellum/Views/ReportCharts.swift:95 | `view:ReportView` | — |
| `view:DomainTestCard` | app/Sources/Parabellum/Views/IntelligenceView.swift:312 | `view:IntelligenceView` | Card, Pill |
| `view:EncryptFolderView` | app/Sources/Parabellum/Views/FinderActionsViews.swift:26 | `view:FinderActionsRoot` | — |
| `view:ExtensionRow` | app/Sources/Parabellum/Views/PermissionsView.swift:352 | `view:PermissionsView` | SeverityBadge, Pill |
| `view:FileVaultCard` | app/Sources/Parabellum/Views/VaultView.swift:623 | `view:VaultView` | Card |
| `view:FinderActionsRoot` | app/Sources/Parabellum/Views/FinderActionsViews.swift:6 | `—` | EncryptFolderView, UnlockCoffreView |
| `view:FinderExtensionStatusView` | app/Sources/Parabellum/Views/SettingsView.swift:887 | `view:SettingsView` | — |
| `view:FindingRow` | app/Sources/Parabellum/Views/ScanView.swift:338 | `view:FindingsList` | VerdictBadge, DetectionList |
| `view:FindingsList` | app/Sources/Parabellum/Views/ScanView.swift:302 | `view:ScanView` | FindingRow |
| `view:FlaggedDomainsCard` | app/Sources/Parabellum/Views/IntelligenceView.swift:243 | `view:IntelligenceView` | Card, Pill |
| `view:FormReviewSheet` | app/Sources/Parabellum/Views/FormReviewSheet.swift:5 | `view:PrivacyView` | — |
| `view:GrantRow` | app/Sources/Parabellum/Views/PermissionsView.swift:244 | `view:PermissionGroupCard` | SeverityBadge, Pill |
| `view:GuardStatusCard` | app/Sources/Parabellum/Views/GuardView.swift:39 | `view:GuardView` | Card, InfoRow |
| `view:GuardView` | app/Sources/Parabellum/Views/GuardView.swift:5 | `screen:behavior` | GuardStatusCard, SuspendedCard, SnapshotsCard, RefreshButton |
| `view:HighRiskCard` | app/Sources/Parabellum/Views/TravelViews.swift:185 | `view:VpnView` | Card, Pill |
| `view:HoldersSheet` | app/Sources/Parabellum/Views/VaultView.swift:840 | `view:VaultView` | — |
| `view:IdentityBullet` | app/Sources/Parabellum/Views/IdentityView.swift:336 | `view:IdentityLimitsCard` | — |
| `view:IdentityCard` | app/Sources/Parabellum/Views/PrivacyView.swift:274 | `view:RemovalTab` | Card, InfoRow, IdentityEditor |
| `view:IdentityEditor` | app/Sources/Parabellum/Views/PrivacyView.swift:341 | `view:IdentityCard` | StringListEditor |
| `view:IdentityLimitsCard` | app/Sources/Parabellum/Views/IdentityView.swift:304 | `view:IdentityView` | Card, IdentityBullet |
| `view:IdentityNameCard` | app/Sources/Parabellum/Views/IdentityView.swift:58 | `view:IdentityView` | Card, Pill, IdentityText, IdentityNote |
| `view:IdentityNetworkCard` | app/Sources/Parabellum/Views/IdentityView.swift:198 | `view:IdentityView` | Card, IdentityText, IdentityNote, Pill |
| `view:IdentityNote` | app/Sources/Parabellum/Views/IdentityView.swift:352 | `view:IdentityNameCard` | — |
| `view:IdentityText` | app/Sources/Parabellum/Views/IdentityView.swift:323 | `view:IdentityNameCard` | — |
| `view:IdentityView` | app/Sources/Parabellum/Views/IdentityView.swift:7 | `screen:identity` | IdentityNote, IdentityNameCard, IdentityNetworkCard, IdentityWebCard, IdentityLimitsCard, RefreshButton |
| `view:IdentityWebCard` | app/Sources/Parabellum/Views/IdentityView.swift:273 | `view:IdentityView` | Card, IdentityText, IdentityBullet, IdentityNote |
| `view:InfoRow` | app/Sources/Parabellum/Views/CommonViews.swift:43 | `view:AlertDetailView` | — |
| `view:IntelHero` | app/Sources/Parabellum/Views/IntelligenceView.swift:72 | `view:IntelligenceView` | StatusRing, Pill |
| `view:IntelStats` | app/Sources/Parabellum/Views/IntelligenceView.swift:146 | `view:IntelligenceView` | StatTile |
| `view:IntelligenceView` | app/Sources/Parabellum/Views/IntelligenceView.swift:5 | `screen:intelligence` | IntelHero, IntelStats, AnomaliesCard, FlaggedDomainsCard, DomainTestCard, ModelsCard, BaselineCard, RefreshButton |
| `view:IphoneCheckSheet` | app/Sources/Parabellum/Views/IphoneCheckSheet.swift:8 | `view:DashboardView` | — |
| `view:JobRow` | app/Sources/Parabellum/Views/ScanView.swift:273 | `view:ScanView` | Pill |
| `view:KeyboardAlertView` | app/Sources/Parabellum/Views/KeyboardAlertView.swift:5 | `—` | — |
| `view:LanDeviceCard` | app/Sources/Parabellum/Views/LanView.swift:297 | `view:LanView` | Pill |
| `view:LanDeviceSheet` | app/Sources/Parabellum/Views/LanView.swift:389 | `view:LanView` | InfoRow |
| `view:LanHeaderCard` | app/Sources/Parabellum/Views/LanView.swift:163 | `view:LanView` | Pill, RouterAdminButton, StatTile |
| `view:LanView` | app/Sources/Parabellum/Views/LanView.swift:6 | `screen:lan` | LanHeaderCard, LanDeviceCard, DataUnavailableView, RefreshButton, LanDeviceSheet |
| `view:LanguageSettingsSection` | app/Sources/Parabellum/Views/LanguageSettingsSection.swift:6 | `view:SettingsView` | — |
| `view:LeakTestCard` | app/Sources/Parabellum/Views/VpnView.swift:278 | `view:VpnView` | Card, InfoRow |
| `view:MailAgentCard` | app/Sources/Parabellum/Views/PrivacyView.swift:603 | `view:RemovalTab` | Card, Pill |
| `view:MainWindowView` | app/Sources/Parabellum/Views/MainWindowView.swift:6 | `view:ParabellumApp` | BrandWordmark, SidebarRow, BannerView, OnboardingView, DisconnectedBar, UnreachableView, DashboardView, ScanView, AlertsView, QuarantineView, PersistenceView, DevicesView, NetworkView, VpnView, TorView, GuardView, PrivacyView, ComponentsView, ReportView, SettingsView, IntelligenceView, LanView, PermissionsView, CleaningView, VaultView, TransferView, IdentityView |
| `view:MenuActionButton` | app/Sources/Parabellum/Views/MenuBarContentView.swift:341 | `view:MenuBarContentView` | — |
| `view:MenuBanner` | app/Sources/Parabellum/Views/MenuBarContentView.swift:374 | `view:MenuBarContentView` | — |
| `view:MenuBarContentView` | app/Sources/Parabellum/Views/MenuBarContentView.swift:6 | `view:ParabellumApp` | MenuBanner, UnreachableView, TravelMenuCard, PanicMenuRow, StatusRing, BrandMark, MenuActionButton, MenuToggleRow, VaultMenuRow |
| `view:MenuBarLabel` | app/Sources/Parabellum/ParabellumApp.swift:48 | `view:ParabellumApp` | — |
| `view:MenuToggleRow` | app/Sources/Parabellum/Views/MenuBarContentView.swift:321 | `view:MenuBarContentView` | — |
| `view:ModelsCard` | app/Sources/Parabellum/Views/IntelligenceView.swift:380 | `view:IntelligenceView` | Card, Pill |
| `view:NetworkRow` | app/Sources/Parabellum/Views/VpnView.swift:358 | `view:NetworksCard` | Pill |
| `view:NetworkSummary` | app/Sources/Parabellum/Views/ReportCharts.swift:196 | `view:ReportView` | — |
| `view:NetworkView` | app/Sources/Parabellum/Views/NetworkView.swift:4 | `screen:network` | Card, RefreshButton, InfoRow |
| `view:NetworksCard` | app/Sources/Parabellum/Views/VpnView.swift:329 | `view:VpnView` | Card, DataUnavailableRow, NetworkRow |
| `view:OnboardingView` | app/Sources/Parabellum/Views/OnboardingView.swift:6 | `view:MainWindowView` | — |
| `view:PanicHoldButton` | app/Sources/Parabellum/Views/PanicViews.swift:32 | `view:PanicMenuRow` | — |
| `view:PanicMenuRow` | app/Sources/Parabellum/Views/PanicViews.swift:8 | `view:MenuBarContentView` | PanicResultCard, PanicHoldButton |
| `view:PanicResultCard` | app/Sources/Parabellum/Views/PanicViews.swift:125 | `view:PanicMenuRow` | — |
| `view:PanicSettingsSection` | app/Sources/Parabellum/Views/PanicViews.swift:183 | `view:SettingsView` | PanicResultCard |
| `view:ParabellumActionsWidget` | app/Widget/ParabellumWidget.swift:437 | `—` | ActionsWidgetView |
| `view:ParabellumApp` | app/Sources/Parabellum/ParabellumApp.swift:6 | `—` | MenuBarContentView, MenuBarLabel, MainWindowView |
| `view:ParabellumScansWidget` | app/Widget/ParabellumWidget.swift:338 | `—` | ScansWidgetView |
| `view:ParabellumStatusWidget` | app/Widget/ParabellumWidget.swift:232 | `—` | StatusWidgetView |
| `view:PasswordCheckCard` | app/Sources/Parabellum/Views/PrivacyToolsViews.swift:111 | `view:BreachesTab` | Card |
| `view:PasswordPromptSheet` | app/Sources/Parabellum/Views/VaultView.swift:790 | `view:VaultView` | — |
| `view:PermissionGroupCard` | app/Sources/Parabellum/Views/PermissionsView.swift:208 | `view:PermissionsView` | GrantRow |
| `view:PermissionsView` | app/Sources/Parabellum/Views/PermissionsView.swift:6 | `screen:permissions` | RefreshButton, StatTile, PermissionGroupCard, DataUnavailableView, Card, ExtensionRow |
| `view:PersistenceRow` | app/Sources/Parabellum/Views/PersistenceView.swift:92 | `view:PersistenceView` | Pill, VerdictBadge, InfoRow |
| `view:PersistenceView` | app/Sources/Parabellum/Views/PersistenceView.swift:4 | `screen:persistence` | DataUnavailableView, PersistenceRow, RefreshButton |
| `view:Pill` | app/Sources/Parabellum/Views/CommonViews.swift:6 | `view:AlertDetailView` | — |
| `view:PrintPage` | app/Sources/Parabellum/Views/ReportPDF.swift:36 | `—` | BrandMark |
| `view:PrintSection` | app/Sources/Parabellum/Views/ReportPDF.swift:69 | `—` | — |
| `view:PrivacySearchResults` | app/Sources/Parabellum/Views/PrivacyView.swift:89 | `view:PrivacyView` | PrivacySearchRow |
| `view:PrivacySearchRow` | app/Sources/Parabellum/Views/PrivacyView.swift:160 | `view:PrivacySearchResults` | Pill |
| `view:PrivacySummaryView` | app/Sources/Parabellum/Views/ReportCharts.swift:246 | `view:ReportView` | — |
| `view:PrivacyToolsTab` | app/Sources/Parabellum/Views/PrivacyToolsViews.swift:295 | `view:PrivacyView` | Card |
| `view:PrivacyView` | app/Sources/Parabellum/Views/PrivacyView.swift:6 | `screen:privacy` | PrivacySearchResults, VisibilityTab, RemovalTab, BreachesTab, AliasesTab, PrivacyToolsTab, RefreshButton, FormReviewSheet |
| `view:QuarantineRow` | app/Sources/Parabellum/Views/QuarantineView.swift:70 | `view:QuarantineView` | DetectionList |
| `view:QuarantineView` | app/Sources/Parabellum/Views/QuarantineView.swift:4 | `screen:quarantine` | DataUnavailableView, QuarantineRow, RefreshButton |
| `view:QuickAction` | app/Sources/Parabellum/Views/DashboardView.swift:460 | `view:ActionsWidgetView` | — |
| `view:RecentItemsCard` | app/Sources/Parabellum/Views/VaultView.swift:398 | `view:VaultView` | Card |
| `view:RecoveryKeySheet` | app/Sources/Parabellum/Views/VaultView.swift:740 | `view:VaultView` | — |
| `view:RefreshButton` | app/Sources/Parabellum/Views/CommonViews.swift:187 | `view:AlertsView` | — |
| `view:RemovalTab` | app/Sources/Parabellum/Views/PrivacyView.swift:248 | `view:PrivacyView` | Card, IdentityCard, CampaignCard, MailAgentCard, RequestsCard |
| `view:ReportView` | app/Sources/Parabellum/Views/ReportView.swift:5 | `screen:report` | Card, DailyActivityChart, NetworkSummary, DnsBlockedChart, TopListChart, AlertKindsChart, PrivacySummaryView, RefreshButton, Pill, StatTile |
| `view:RequestRow` | app/Sources/Parabellum/Views/PrivacyView.swift:672 | `view:RequestsCard` | Pill |
| `view:RequestsCard` | app/Sources/Parabellum/Views/PrivacyView.swift:499 | `view:RemovalTab` | Card, DataUnavailableRow, RequestRow, ComplaintSheet |
| `view:RouterAdminButton` | app/Sources/Parabellum/Views/LanView.swift:137 | `view:LanHeaderCard` | — |
| `view:SafeDocumentCard` | app/Sources/Parabellum/Views/SafeDocumentViews.swift:126 | `view:SafeDocumentRow` | Card |
| `view:SafeDocumentRow` | app/Sources/Parabellum/Views/SafeDocumentViews.swift:86 | `view:ScanView` | SafeDocumentCard |
| `view:ScanView` | app/Sources/Parabellum/Views/ScanView.swift:5 | `screen:scan` | SafeDocumentRow, RefreshButton, DataUnavailableRow, JobRow, FindingsList |
| `view:ScansWidgetView` | app/Widget/ParabellumWidget.swift:245 | `view:ParabellumScansWidget` | — |
| `view:SettingsView` | app/Sources/Parabellum/Views/SettingsView.swift:6 | `screen:settings` | LanguageSettingsSection, TravelSettingsSection, ShortcutsSettingsSection, PanicSettingsSection, StringListEditor, FinderExtensionStatusView |
| `view:SeverityBadge` | app/Sources/Parabellum/Views/CommonViews.swift:34 | `view:AlertDetailView` | Pill |
| `view:SeverityChip` | app/Sources/Parabellum/Views/AlertsView.swift:292 | `view:AlertsView` | — |
| `view:SeverityHeader` | app/Sources/Parabellum/Views/AlertsView.swift:279 | `view:AlertsView` | — |
| `view:ShortcutsSettingsSection` | app/Sources/Parabellum/Views/TravelViews.swift:414 | `view:SettingsView` | — |
| `view:ShredCard` | app/Sources/Parabellum/Views/VaultView.swift:434 | `view:VaultView` | Card, VaultDropZone, ShredReportRow |
| `view:ShredConfirmSheet` | app/Sources/Parabellum/Views/VaultView.swift:520 | `view:VaultView` | ShredReportRow |
| `view:ShredReportRow` | app/Sources/Parabellum/Views/VaultView.swift:476 | `view:ShredCard` | — |
| `view:SidebarRow` | app/Sources/Parabellum/Views/MainWindowView.swift:244 | `view:MainWindowView` | — |
| `view:SnapshotRow` | app/Sources/Parabellum/Views/GuardView.swift:225 | `view:SnapshotsCard` | Pill |
| `view:SnapshotsCard` | app/Sources/Parabellum/Views/GuardView.swift:170 | `view:GuardView` | Card, InfoRow, DataUnavailableRow, SnapshotRow |
| `view:StatTile` | app/Sources/Parabellum/Design.swift:216 | `view:CleaningView` | — |
| `view:StatusRing` | app/Sources/Parabellum/Design.swift:188 | `view:DashboardView` | — |
| `view:StatusWidgetView` | app/Widget/ParabellumWidget.swift:121 | `view:ParabellumStatusWidget` | — |
| `view:StringListEditor` | app/Sources/Parabellum/Views/CommonViews.swift:242 | `view:IdentityEditor` | — |
| `view:SuspendedCard` | app/Sources/Parabellum/Views/GuardView.swift:100 | `view:GuardView` | Card |
| `view:TopListChart` | app/Sources/Parabellum/Views/ReportCharts.swift:127 | `view:ReportView` | — |
| `view:TorAppRow` | app/Sources/Parabellum/Views/TorView.swift:218 | `view:TorAppsCard` | Pill |
| `view:TorAppsCard` | app/Sources/Parabellum/Views/TorView.swift:180 | `view:TorView` | Card, TorAppRow, TorNote |
| `view:TorBullet` | app/Sources/Parabellum/Views/TorView.swift:280 | `view:TorLimitsCard` | — |
| `view:TorLimitsCard` | app/Sources/Parabellum/Views/TorView.swift:252 | `view:TorView` | Card, TorBullet |
| `view:TorNote` | app/Sources/Parabellum/Views/TorView.swift:296 | `view:TorAppsCard` | — |
| `view:TorStatusCard` | app/Sources/Parabellum/Views/TorView.swift:60 | `view:TorView` | Card, TorNote |
| `view:TorUncoveredCard` | app/Sources/Parabellum/Views/TorView.swift:152 | `view:TorView` | Card |
| `view:TorView` | app/Sources/Parabellum/Views/TorView.swift:7 | `screen:tor` | TorNote, TorStatusCard, TorUncoveredCard, TorAppsCard, TorLimitsCard |
| `view:TransferActivity` | app/Sources/Parabellum/Views/TransferView.swift:713 | `view:TransferReceiveSection` | — |
| `view:TransferConsentCard` | app/Sources/Parabellum/Views/TransferView.swift:500 | `view:TransferReceiveSection` | Card |
| `view:TransferCopyButton` | app/Sources/Parabellum/Views/TransferView.swift:399 | `view:TransferLinkBox` | — |
| `view:TransferDropZone` | app/Sources/Parabellum/Views/TransferView.swift:115 | `view:TransferFilesCard` | — |
| `view:TransferFilesCard` | app/Sources/Parabellum/Views/TransferView.swift:84 | `view:TransferSendSection` | Card, TransferDropZone |
| `view:TransferLinkBox` | app/Sources/Parabellum/Views/TransferView.swift:375 | `view:TransferPackedCard` | TransferCopyButton |
| `view:TransferOptionsCard` | app/Sources/Parabellum/Views/TransferView.swift:162 | `view:TransferSendSection` | Card |
| `view:TransferOutcomeCard` | app/Sources/Parabellum/Views/TransferView.swift:774 | `view:TransferReceiveSection` | Card |
| `view:TransferPackedCard` | app/Sources/Parabellum/Views/TransferView.swift:275 | `view:TransferSendSection` | Card, TransferSealedSummary, TransferLinkBox, TransferCopyButton |
| `view:TransferPasswordCard` | app/Sources/Parabellum/Views/TransferView.swift:581 | `view:TransferReceiveSection` | Card, TransferStopButton |
| `view:TransferProposedLinkCard` | app/Sources/Parabellum/Views/TransferView.swift:475 | `view:TransferReceiveSection` | Card |
| `view:TransferReceiveSection` | app/Sources/Parabellum/Views/TransferView.swift:433 | `view:TransferView` | TransferProposedLinkCard, TransferConsentCard, Card, TransferActivity, TransferStopButton, TransferPasswordCard, TransferReceivedCard, TransferOutcomeCard |
| `view:TransferReceivedCard` | app/Sources/Parabellum/Views/TransferView.swift:619 | `view:TransferReceiveSection` | Card, TransferScanStatus |
| `view:TransferScanStatus` | app/Sources/Parabellum/Views/TransferView.swift:647 | `view:TransferReceivedCard` | — |
| `view:TransferSealedSummary` | app/Sources/Parabellum/Views/TransferView.swift:343 | `view:TransferPackedCard` | — |
| `view:TransferSendProgressCard` | app/Sources/Parabellum/Views/TransferView.swift:245 | `view:TransferSendSection` | Card, TransferActivity, TransferSealedSummary, TransferLinkBox, TransferStopButton |
| `view:TransferSendSection` | app/Sources/Parabellum/Views/TransferView.swift:39 | `view:TransferView` | TransferFilesCard, TransferOptionsCard, TransferSendProgressCard, TransferPackedCard, TransferOutcomeCard |
| `view:TransferStopButton` | app/Sources/Parabellum/Views/TransferView.swift:755 | `view:TransferPasswordCard` | — |
| `view:TransferView` | app/Sources/Parabellum/Views/TransferView.swift:8 | `screen:transfer` | TransferSendSection, TransferReceiveSection |
| `view:TravelCard` | app/Sources/Parabellum/Views/TravelViews.swift:104 | `view:VpnView` | Card, Pill |
| `view:TravelDashboardTile` | app/Sources/Parabellum/Views/TravelViews.swift:73 | `view:DashboardView` | StatTile |
| `view:TravelMenuCard` | app/Sources/Parabellum/Views/TravelViews.swift:8 | `view:MenuBarContentView` | — |
| `view:TravelSettingsSection` | app/Sources/Parabellum/Views/TravelViews.swift:395 | `view:SettingsView` | — |
| `view:UnlockCoffreView` | app/Sources/Parabellum/Views/FinderActionsViews.swift:131 | `view:FinderActionsRoot` | — |
| `view:UnreachableView` | app/Sources/Parabellum/Views/MainWindowView.swift:176 | `view:MainWindowView` | StatusRing |
| `view:VaultDashboardTile` | app/Sources/Parabellum/Views/VaultView.swift:1006 | `view:DashboardView` | StatTile |
| `view:VaultDropZone` | app/Sources/Parabellum/Views/VaultView.swift:319 | `view:AddToVaultCard` | — |
| `view:VaultHero` | app/Sources/Parabellum/Views/VaultView.swift:134 | `view:VaultView` | StatusRing |
| `view:VaultMenuRow` | app/Sources/Parabellum/Views/VaultView.swift:976 | `view:MenuBarContentView` | — |
| `view:VaultSettingsCard` | app/Sources/Parabellum/Views/VaultView.swift:655 | `view:VaultView` | Card |
| `view:VaultView` | app/Sources/Parabellum/Views/VaultView.swift:7 | `screen:vault` | VaultHero, AddToVaultCard, RecentItemsCard, CreateVaultCard, ShredCard, FileVaultCard, VaultSettingsCard, RefreshButton, RecoveryKeySheet, PasswordPromptSheet, ShredConfirmSheet, HoldersSheet, ChangePasswordSheet, DestroyVaultSheet, StatTile |
| `view:VerdictBadge` | app/Sources/Parabellum/Views/CommonViews.swift:26 | `view:FindingRow` | Pill |
| `view:VisibilityActionRow` | app/Sources/Parabellum/Views/VisibilityView.swift:64 | `view:VisibilityActionsCard` | — |
| `view:VisibilityActionsCard` | app/Sources/Parabellum/Views/VisibilityView.swift:42 | `view:VisibilityTab` | Card, VisibilityActionRow |
| `view:VisibilityAreaRow` | app/Sources/Parabellum/Views/VisibilityView.swift:232 | `view:VisibilityScoreCard` | Pill, VisibilityBar |
| `view:VisibilityBar` | app/Sources/Parabellum/Views/VisibilityView.swift:209 | `view:VisibilityAreaRow` | — |
| `view:VisibilityLimitsCard` | app/Sources/Parabellum/Views/VisibilityView.swift:305 | `view:VisibilityTab` | Card |
| `view:VisibilityScoreCard` | app/Sources/Parabellum/Views/VisibilityView.swift:162 | `view:VisibilityTab` | Card, VisibilityBar, VisibilityAreaRow |
| `view:VisibilityTab` | app/Sources/Parabellum/Views/VisibilityView.swift:6 | `view:PrivacyView` | Card, DataUnavailableRow, VisibilityActionsCard, VisibilityScoreCard, VisibilityLimitsCard |
| `view:VpnExternalCard` | app/Sources/Parabellum/Views/VpnView.swift:236 | `view:VpnView` | Card, InfoRow |
| `view:VpnImportSheet` | app/Sources/Parabellum/Views/VpnView.swift:394 | `view:VpnView` | — |
| `view:VpnKeyCreateSheet` | app/Sources/Parabellum/Views/VpnKeyView.swift:195 | `view:VpnKeySection` | — |
| `view:VpnKeyRow` | app/Sources/Parabellum/Views/VpnKeyView.swift:97 | `view:VpnKeySection` | Pill |
| `view:VpnKeySection` | app/Sources/Parabellum/Views/VpnKeyView.swift:7 | `view:VpnView` | Card, VpnKeyCreateSheet, VpnKeyRow |
| `view:VpnProfileCard` | app/Sources/Parabellum/Views/VpnView.swift:169 | `view:VpnView` | Card, InfoRow |
| `view:VpnStatusCard` | app/Sources/Parabellum/Views/VpnView.swift:51 | `view:VpnView` | Card, Pill, InfoRow |
| `view:VpnView` | app/Sources/Parabellum/Views/VpnView.swift:5 | `screen:vpn` | TravelCard, HighRiskCard, VpnStatusCard, VpnProfileCard, VpnExternalCard, LeakTestCard, VpnKeySection, NetworksCard, RefreshButton, VpnImportSheet |

## Commandes daemon → actions de l'app

| Commande | Ligne | Utilisée par |
|---|---|---|
| `adblockStatus` | Request.swift:59 | AppModel.loadAdblock |
| `aliasCreate` | Request.swift:192 | AppModel.createAlias |
| `aliasList` | Request.swift:190 | AppModel.loadPrivacy |
| `breachCheckNow` | Request.swift:184 | AppModel.checkBreachesNow |
| `breachList` | Request.swift:182 | AppModel.loadPrivacy |
| `breachSetHandled` | Request.swift:186 | AppModel.setBreach |
| `cancelScan` | Request.swift:16 | AppModel.cancelScan |
| `createSnapshot` | Request.swift:139 | AppModel.createSnapshot |
| `dailyReport` | Request.swift:71 | AppModel.handle, AppModel.loadDailyReport |
| `deleteQuarantined` | Request.swift:32 | AppModel.deleteQuarantined |
| `dnsPause` | Request.swift:57 | AppModel.pauseDns |
| `exportAlerts` | Request.swift:91 | AlertExportSheet |
| `fullScan` | Request.swift:89 | AppModel.startFullScan |
| `generateDailyReport` | Request.swift:75 | AppModel.generateDailyReport |
| `getConfig` | Request.swift:61 | AppModel.loadConfig |
| `getDns` | Request.swift:52 | — |
| `getJob` | Request.swift:20 | AppModel.loadJobDetail |
| `guardStatus` | Request.swift:135 | AppModel.loadGuardStatus |
| `highRiskEnable` | Request.swift:228 | TravelStore.enableHighRisk |
| `identityMask` | Request.swift:257 | IdentityStore.mask |
| `identityRestore` | Request.swift:259 | IdentityStore.restore |
| `identityStatus` | Request.swift:254 | IdentityStore.refresh |
| `installComponent` | Request.swift:48 | AppModel.installComponent |
| `intelAllowDomain` | Request.swift:200 | IntelligenceStore.allow |
| `intelMarkNormal` | Request.swift:202 | IntelligenceStore.markNormal |
| `intelResetBaseline` | Request.swift:204 | IntelligenceStore.resetBaseline |
| `intelScoreDomain` | Request.swift:198 | IntelligenceStore.scoreTestDomain |
| `intelStatus` | Request.swift:196 | IntelligenceStore.refresh |
| `iphoneBackups` | Request.swift:84 | IphoneCheckSheet |
| `iphoneCheck` | Request.swift:87 | IphoneCheckSheet |
| `lanForgetDevice` | Request.swift:215 | LanStore.forget |
| `lanPorts` | Request.swift:217 | LanStore.checkPorts |
| `lanScan` | Request.swift:211 | LanStore.scan |
| `lanSetDevice` | Request.swift:213 | LanStore.rename, LanStore.setKnown |
| `lanStatus` | Request.swift:208 | LanStore.refresh |
| `listAlerts` | Request.swift:22 | AppModel.loadAlerts, AppModel.loadMoreAlerts |
| `listComponents` | Request.swift:46 | AppModel.loadComponents |
| `listDailyReports` | Request.swift:73 | AppModel.loadDailyReport |
| `listDevices` | Request.swift:40 | AppModel.loadDevices |
| `listJobs` | Request.swift:18 | AppModel.loadJobs |
| `listNetworks` | Request.swift:117 | AppModel.loadNetworks |
| `listPersistence` | Request.swift:36 | AppModel.loadPersistence |
| `listQuarantine` | Request.swift:26 | AppModel.loadQuarantine |
| `listSnapshots` | Request.swift:137 | AppModel.loadSnapshots |
| `mailAgentRun` | Request.swift:178 | AppModel.runMailAgentNow |
| `mailAgentRunNow` | Request.swift:180 | AppModel.runMailAgentImmediately |
| `mailAgentStatus` | Request.swift:176 | AppModel.loadPrivacy, AppModel.runMailAgentImmediately |
| `panicCutNetwork` | Request.swift:236 | PanicStore.cutNetwork |
| `panicRestoreNetwork` | Request.swift:238 | PanicStore.restore |
| `panicStatus` | Request.swift:234 | PanicStore.refresh |
| `permissionsAudit` | Request.swift:219 | PermissionsStore.refreshAudit |
| `ping` | Request.swift:10 | — |
| `posture` | Request.swift:96 | AppModel.loadPosture |
| `privacyComplaint` | Request.swift:163 | AppModel.complaint |
| `privacyDraft` | Request.swift:161 | AppModel.writeDraft |
| `privacyFormPlan` | Request.swift:166 | AppModel.formPlan |
| `privacyFormResult` | Request.swift:168 | AppModel.reportForm |
| `privacyFormsResume` | Request.swift:174 | — |
| `privacyFormsSettings` | Request.swift:170 | — |
| `privacyGetProfile` | Request.swift:146 | AppModel.loadPrivacy, AppModel.revealIdentity |
| `privacyListBrokers` | Request.swift:150 | AppModel.loadPrivacy |
| `privacyListRequests` | Request.swift:152 | AppModel.loadRemovalRequests |
| `privacySetFormsSettings` | Request.swift:172 | — |
| `privacySetProfile` | Request.swift:148 | AppModel.saveIdentity |
| `privacyStartRemoval` | Request.swift:157 | AppModel.startRemoval |
| `privacySummary` | Request.swift:154 | AppModel.loadRemovalRequests, AppModel.updateRequest |
| `privacyUpdateRequest` | Request.swift:159 | AppModel.updateRequest |
| `purgeSnapshots` | Request.swift:94 | VaultStore.purgeLocalSnapshots |
| `quarantinePath` | Request.swift:28 | AppModel.quarantineFile |
| `report` | Request.swift:264 | AppModel.refresh, AppModel.openSectionLink |
| `reportFalsePositive` | Request.swift:34 | AppModel.reportFalsePositive |
| `resolveAlert` | Request.swift:24 | AppModel.resolve, AppModel.resolveMany, BulkAlertsView, AlertDetailView |
| `restore` | Request.swift:30 | AppModel.restore |
| `restoreFromSnapshot` | Request.swift:142 | AppModel.restore |
| `retroHunt` | Request.swift:79 | AppModel.retroHunt |
| `scan` | Request.swift:14 | AppModel.refresh, AppModel.startScan, AppModel.pickAndScan, AppModel.scanDownloads, TransferStore.scan, TransferStore.showScan |
| `setComponentAutoUpdate` | Request.swift:50 | AppModel.setAutoUpdate |
| `setConfig` | Request.swift:67 | AppModel.saveConfig |
| `setDeviceTrust` | Request.swift:42 | AppModel.setDeviceTrust, AppModel.decideKeyboardTrust |
| `setDns` | Request.swift:54 | AppModel.setDns |
| `setNetworkTrust` | Request.swift:119 | AppModel.setNetworkTrust |
| `setPersistenceStatus` | Request.swift:38 | AppModel.setPersistence |
| `setProtection` | Request.swift:69 | AppModel.setProtection |
| `spywareScan` | Request.swift:82 | AppModel.spywareScan |
| `status` | Request.swift:12 | AppModel.refreshStatus |
| `subscribe` | Request.swift:98 | — |
| `torAddApp` | Request.swift:248 | TorStore.pickAndAdd |
| `torDisable` | Request.swift:246 | TorStore.disable |
| `torEnable` | Request.swift:244 | TorStore.enable |
| `torRemoveApp` | Request.swift:250 | TorStore.remove |
| `torStatus` | Request.swift:242 | TorStore.refresh |
| `travelDisable` | Request.swift:230 | TravelStore.disable |
| `travelEnable` | Request.swift:225 | TravelStore.enable |
| `travelStatus` | Request.swift:223 | TravelStore.load |
| `updateNow` | Request.swift:44 | AppModel.updateNow |
| `visibilityReport` | Request.swift:188 | AppModel.loadVisibility |
| `vpnConnect` | Request.swift:104 | AppModel.vpnConnect |
| `vpnDisconnect` | Request.swift:106 | AppModel.vpnDisconnect |
| `vpnImportProfile` | Request.swift:109 | AppModel.importVpnProfile |
| `vpnKeyCreate` | Request.swift:125 | AppModel.createVpnKey |
| `vpnKeyRevoke` | Request.swift:129 | AppModel.revokeUnwantedVpnKey, AppModel.revokeVpnKey |
| `vpnKeyStatus` | Request.swift:123 | AppModel.fetchVpnKeyStatus |
| `vpnKeyUse` | Request.swift:131 | AppModel.useVpnKey |
| `vpnLeakTest` | Request.swift:113 | AppModel.runLeakTest |
| `vpnListServices` | Request.swift:115 | AppModel.loadExternalVpnServices |
| `vpnRemoveProfile` | Request.swift:111 | AppModel.removeVpnProfile |
| `vpnStatus` | Request.swift:102 | AppModel.loadVpnStatus |
| `weeklyReport` | Request.swift:77 | — |

## À vérifier

Vues sans parent trouvé (racines : widgets, barre de menus, fenêtres, Finder ; ou code mort) : `FinderActionsRoot`, `KeyboardAlertView`, `ParabellumActionsWidget`, `ParabellumApp`, `ParabellumScansWidget`, `ParabellumStatusWidget`, `PrintPage`, `PrintSection`

Commandes daemon jamais appelées par l'app (CLI seulement, ou code mort) : `getDns`, `ping`, `privacyFormsResume`, `privacyFormsSettings`, `privacySetFormsSettings`, `subscribe`, `weeklyReport`
