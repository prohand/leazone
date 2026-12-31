import type { components } from "./schema"

type S = components["schemas"]

export type Problem = S["Problem"]
export type Role = S["Role"]
export type SystemInfo = S["SystemInfo"]
export type SessionState = S["SessionState"]
export type SessionStateName = SessionState["state"]
export type MfaMethod = NonNullable<SessionState["mfaMethods"]>[number]
export type EnrollMethod = NonNullable<SessionState["allowedMfaMethods"]>[number]
export type WebAuthnBegin = S["WebAuthnBegin"]
export type WebAuthnFinish = S["WebAuthnFinish"]
export type MfaEnrollResult = S["MfaEnrollResult"]
export type Me = S["Me"]
export type Passkey = S["Passkey"]
export type Session = S["Session"]
export type ApiToken = S["ApiToken"]
export type User = S["User"]
export type SecuritySettings = S["SecuritySettings"]
export type SsoSettings = S["SsoSettings"]
export type SsoInput = S["SsoInput"]
export type TlsInfo = S["TlsInfo"]
export type KeyExchange = S["KeyExchange"]
export type AcmeView = S["AcmeView"]
export type AcmeProvider = S["AcmeProvider"]
export type AcmeStatus = S["AcmeStatus"]
export type AuditEntry = S["AuditEntry"]

// ---- Phase 2: interfaces and DNS ----
export type NetAddress = S["NetAddress"]
export type DnsListener = S["DnsListener"]
export type NetInterface = S["NetInterface"]
export type InterfaceType = NonNullable<NetInterface["type"]>
export type DnsSettings = S["DnsSettings"]
export type DnsStatus = S["DnsStatus"]
export type LookupResult = S["LookupResult"]
export type Soa = S["Soa"]
export type Zone = S["Zone"]
export type ZoneInput = S["ZoneInput"]
export type RecordType = S["RecordType"]
export type DnsRecord = S["Record"]
export type RecordInput = S["RecordInput"]
export type RecordData = S["RecordData"]
export type ForwarderProtocol = S["ForwarderProtocol"]
export type ForwarderInput = S["ForwarderInput"]
export type Forwarder = S["Forwarder"]
export type ForwarderTest = S["ForwarderTest"]
export type DnsView = S["DnsView"]
export type TsigKey = S["TsigKey"]
export type TsigKeyInput = S["TsigKeyInput"]
export type TsigAlgorithm = S["TsigAlgorithm"]
export type TsigUsage = S["TsigUsage"]
export type ZoneTransfer = S["ZoneTransfer"]
export type SecondaryZone = S["SecondaryZone"]
export type SecondaryState = NonNullable<S["SecondaryZoneStatus"]["state"]>
export type SecondaryRecord = S["SecondaryRecord"]

// ---- Phase 3: DHCP, VLANs, import ----
export type Vlan = S["Vlan"]
export type VlanInput = S["VlanInput"]
export type VlanOverview = S["VlanOverview"]
export type VlanInterface = NonNullable<VlanOverview["interfaces"]>[number]
export type ScopeUsage = S["ScopeUsage"]
export type ScopeMode = NonNullable<ScopeUsage["mode"]>
export type DhcpStatus = S["DhcpStatus"]
export type DhcpOption = S["DhcpOption"]
export type DhcpOptionType = DhcpOption["type"]
export type IpRange = S["IpRange"]
export type ScopeInput = S["ScopeInput"]
export type Scope = S["Scope"]
export type ReservationInput = S["ReservationInput"]
export type Reservation = S["Reservation"]
export type Lease = S["Lease"]
export type InventoryDevice = S["InventoryDevice"]
export type DeviceLabel = S["DeviceLabel"]
export type DhcpClass = S["DhcpClass"]
export type NextFreeIp = S["NextFreeIp"]
export type ReservationImportResult = S["ReservationImportResult"]
export type ReservationImportLine = NonNullable<ReservationImportResult["lines"]>[number]
export type LeaseState = NonNullable<Lease["state"]>
export type TechnitiumImportInput = S["TechnitiumImportInput"]
export type ImportItem = S["ImportItem"]
export type ImportReport = S["ImportReport"]

// ---- Phase 4: high availability ----
export type ClusterView = S["ClusterView"]
export type ClusterNode = S["ClusterNode"]
export type ClusterRole = S["ClusterRole"]
export type ClusterSettings = S["ClusterSettings"]
export type ClusterWitness = NonNullable<ClusterView["witness"]>
export type ClusterGap = NonNullable<ClusterView["gaps"]>[number]
export type ClusterTerm = NonNullable<ClusterView["history"]>[number]
export type ClusterVip = NonNullable<ClusterView["vip"]>
export type Conflict = S["Conflict"]

// ---- Phase 5: optional modules (ad blocking, DNSSEC) ----
export type Modules = S["Modules"]
export type ModuleName = keyof Modules
export type BlockingSettings = S["BlockingSettings"]
export type BlockingStatus = S["BlockingStatus"]
export type BlockListInput = S["BlockListInput"]
export type BlockList = S["BlockList"]
export type BlockListFormat = NonNullable<BlockListInput["format"]>
export type BlockRule = S["BlockRule"]
export type BlockRuleKind = NonNullable<BlockRule["kind"]>
export type BlockPolicyInput = S["BlockPolicyInput"]
export type BlockPolicy = S["BlockPolicy"]
export type BlockTargetKind = BlockPolicyInput["targetKind"]
export type BlockService = S["BlockService"]
export type SafeSearch = S["SafeSearch"]
export type ServiceSet = S["ServiceSet"]
export type ServiceRule = S["ServiceRule"]
export type ServiceRuleInput = S["ServiceRuleInput"]
export type ServiceTargetKind = ServiceRuleInput["targetKind"]
export type DnssecKey = S["DnssecKey"]
export type DnssecKeyState = NonNullable<DnssecKey["state"]>
export type DnssecZone = S["DnssecZone"]

// ---- Phase 6: dashboard, logs, backup/restore ----
export type Dashboard = S["Dashboard"]
export type DashboardDns = NonNullable<Dashboard["dns"]>
export type SeriesPoint = NonNullable<DashboardDns["series"]>[number]
export type DashboardScope = NonNullable<NonNullable<Dashboard["dhcp"]>["scopes"]>[number]
export type DashboardHa = NonNullable<Dashboard["ha"]>
export type DashboardBlocking = NonNullable<Dashboard["blocking"]>
export type TopCount = S["TopCount"]
export type Stats = S["Stats"]
export type StatsPeriod = NonNullable<Stats["period"]>
export type StatsDns = NonNullable<Stats["dns"]>
export type StatsDnsPoint = NonNullable<StatsDns["series"]>[number]
export type StatsDhcp = NonNullable<Stats["dhcp"]>
export type StatsDhcpPoint = NonNullable<StatsDhcp["series"]>[number]
export type StatsScope = NonNullable<Stats["scopes"]>[number]
export type StatsScopeHistory = NonNullable<StatsDhcp["scopes"]>[number]
export type StatsHaNode = NonNullable<Stats["ha"]>[number]
export type StatsFailover = NonNullable<Stats["failovers"]>[number]
export type ForwarderHistory = S["ForwarderHistory"]
export type ForwarderConfig = S["ForwarderConfig"]
export type DashboardForwarder = NonNullable<Dashboard["forwarders"]>[number]
export type DnsLogEntry = S["DnsLogEntry"]
export type DnsLogSource = NonNullable<DnsLogEntry["source"]>
export type DhcpLogEntry = S["DhcpLogEntry"]
export type DhcpLogEvent = NonNullable<DhcpLogEntry["event"]>
export type LogSettings = S["LogSettings"]
export type LogStatus = S["LogStatus"]
export type BackupDestination = S["BackupDestination"]
export type BackupDestinationInput = S["BackupDestinationInput"]
export type BackupCopy = S["BackupCopy"]
export type RestoreResult = S["RestoreResult"]
export type HistoryEntry = S["HistoryEntry"]
export type HistoryChange = S["HistoryChange"]

// ---- Settings saved from the interface (formerly environment variables) ----
export type GeneralSettings = S["GeneralSettings"]
export type UpdateState = S["UpdateState"]
export type Dhcp6Settings = S["DHCP6Settings"]
export type Dhcp6View = S["DHCP6View"]
export type Scope6 = S["Scope6"]
export type Scope6Input = S["Scope6Input"]
export type Reservation6 = S["Reservation6"]
export type Reservation6Input = S["Reservation6Input"]
export type Lease6 = S["Lease6"]
export type ClusterSetup = S["ClusterSetup"]
export type ClusterSetupView = S["ClusterSetupView"]
export type ClusterSetupRequest = S["ClusterSetupRequest"]
export type ClusterCredentials = S["ClusterCredentials"]

// ---- Notifications (alerts to the administrators) ----
export type NotifyView = S["NotifyView"]
export type NotifyChannelView = S["NotifyChannelView"]
export type NotifyChannelStatus = S["NotifyChannelStatus"]
export type NotifyChannelInput = S["NotifyChannelInput"]
export type NotifyEventType = S["NotifyEventType"]
export type NotifyChannelType = S["NotifyChannel"]["type"]
