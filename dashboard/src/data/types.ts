/**
 * Domain types for the AEGIS dashboard.
 * These mirror the PRD (sections 7.1–7.11). Field names are provisional
 * until the team locks the internal event schema (PRD §15).
 */

export type ISODate = string;

/** Derived from "last data received", not from security posture. */
export type AgentStatus = 'online' | 'delayed' | 'offline' | 'unknown';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** Confidence separates evidentiary strength from threat impact (Feature 2). */
export type Confidence = 'confirmed' | 'high' | 'suspected' | 'low';

/** Operator-driven investigation lifecycle (Feature 4). Manual record-keeping, never auto-remediation. */
export type InvestigationStatus =
  | 'new'
  | 'investigating'
  | 'resolved'
  | 'false_positive'
  | 'reopened'
  | 'unverified'
  | 'triaged'
  | 'contained'
  | 'escalated'
  | 'closed';

export interface InvestigationNote {
  id: string;
  author: string;
  ts: ISODate;
  note: string;
  statusTransition?: InvestigationStatus;
}

/** Evidence provenance tracking ingestion origin (Feature 1). */
export interface EvidenceProvenance {
  source: SourceId | string;
  sourceLabel: string;
  logFilePath: string;
  collector: string;
  ingestedAt: ISODate;
  parser: string;
  integrityHash?: string;
}

/** Alert grouping / deduplication metadata (Feature 3). */
export interface AlertGrouping {
  groupKey: string;
  count: number;
  firstSeenAt: ISODate;
  lastSeenAt: ISODate;
  targetEntity?: string;
  sourceEntity?: string;
  sampleEventIds: string[];
}

/** Transparent rule explanation & condition match (Feature 7). */
export interface RuleLogic {
  ruleId: string;
  ruleName: string;
  condition: string;
  observed: string;
  mitreAttackId?: string;
  mitreAttackName?: string;
  rationale: string;
}

/** MVP log sources (PRD §7.3). */
export type SourceId = 'ssh-auth' | 'nginx-access' | 'nginx-error' | 'auditd' | 'syslog';

export type SourceStatus = 'collecting' | 'gap' | 'error' | 'not_configured';

export interface DatabaseStorageStats {
  databaseSizeBytes: number;
  totalIncidents: number;
  resolvedIncidents: number;
  totalSecurityRuns: number;
  totalSecurityFindings: number;
  resolvedSecurityFindings: number;
  totalAuditLogs: number;
  oldestRecordDate?: string | null;
  newestRecordDate?: string | null;
}

export interface PurgeDataResult {
  policy: string;
  cutoffDate: string;
  targetScope: string;
  dryRun: boolean;
  purgedIncidents: number;
  purgedAlerts: number;
  purgedFindings: number;
  purgedRuns: number;
  purgedAuditLogs: number;
  vacuumed: boolean;
  databaseSizeBytesBefore: number;
  databaseSizeBytesAfter: number;
}


export interface LogSource {
  id: SourceId;
  path: string;
  status: SourceStatus;
  lastEventAt: ISODate | null;
  /** Human-readable status detail, e.g. "Permission denied reading file". */
  detail?: string;
}

export interface HostMetrics {
  cpuPercent: number;
  ramUsedMb: number;
  ramTotalMb: number;
  ramPercent: number;
  diskUsedGb: number;
  diskTotalGb: number;
  diskPercent: number;
  netRxMbps: number;
  netTxMbps: number;
  loadAvg1m: number;
  uptimeHours: number;
  sampledAt?: ISODate | null;
}

export interface Host {
  id: string;
  hostname: string;
  os: string;
  agentVersion: string;
  agentStatus: AgentStatus;
  lastDataAt: ISODate | null;
  lastScRunAt: ISODate | null;
  sources: LogSource[];
  metrics?: HostMetrics | null;
}

export interface TelemetryGap {
  id: string;
  hostId: string;
  source: SourceId | 'agent';
  start: ISODate;
  /** null = gap is still ongoing. */
  end: ISODate | null;
  reason: string;
}

export interface NormalizedEvent {
  id: string;
  ts: ISODate;
  hostId: string;
  source: SourceId;
  type: string;
  /** Already-sanitized summary line. Never contains secrets. */
  message: string;
  fields?: Record<string, string>;
}

export type AiState = 'not_requested' | 'pending' | 'ready' | 'failed';
export type AiRole = 'SC Analysis Agent' | 'RM Analysis Agent' | 'Reporting Agent';

export interface AiAnalysis {
  state: AiState;
  role: AiRole;
  keySlot?: string;
  generatedAt?: ISODate;
  summary?: string;
  evidenceRefs?: string[];
  uncertainty?: string;
  nextSteps?: string[];
  error?: string;
}

/** Runtime Monitor alert, produced by the deterministic Rules Engine. */
export interface Alert {
  kind: 'alert';
  id: string;
  ruleId: string;
  ruleVersion: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  investigationStatus: InvestigationStatus;
  investigationNotes?: InvestigationNote[];
  provenance: EvidenceProvenance;
  grouping?: AlertGrouping;
  ruleLogic?: RuleLogic;
  hostId: string;
  source: SourceId;
  detectedAt: ISODate;
  /** Plain-language description of the rule condition that matched. */
  reason: string;
  supportingEventIds: string[];
  ai: AiAnalysis;
}

export type FindingStatus = 'fail' | 'pass' | 'warning' | 'not_applicable' | 'error' | 'not_checked' | 'resolved';

/** Security Checker result (read-only host check). */
export interface Finding {
  kind: 'finding';
  id: string;
  runId?: string;
  checkId: string;
  title: string;
  category?: string;
  status: FindingStatus;
  severity: Severity;
  confidence?: Confidence;
  provenance?: EvidenceProvenance;
  ruleLogic?: RuleLogic;
  hostId: string;
  checkedAt: ISODate;
  actualValue?: string;
  expectedValue?: string;
  securityImpact?: string;
  recommendation?: string;
  evidenceSummary?: string;
  remediationReference?: string;
  indicators: string[];
  resolvedAt?: ISODate;
  resolutionNotes?: string;
  resolvedBy?: string;
  /** What this check can and cannot see. */
  limits: string;
  ai: AiAnalysis;
}

/** Audit trail of all human operator actions (Feature 6). */
export interface OperatorAuditLog {
  id: string;
  ts: ISODate;
  actor: string;
  action: 'start_evidence' | 'stop_evidence' | 'update_investigation' | 'request_report' | 'export_pdf' | string;
  targetType: 'evidence_session' | 'alert' | 'report' | 'host' | string;
  targetId: string;
  summary: string;
  details?: Record<string, unknown>;
}

/** Portable AI Investigation & Remediation Handoff Document (PRD §4). */
export interface HandoffDocument {
  alertId: string;
  hostId: string;
  hostname: string;
  title: string;
  severity: Severity;
  ruleId: string;
  generatedAt: ISODate;
  filename: string;
  markdown: string;
  confirmedFacts: string[];
  unverifiedHypotheses: string[];
  missingTelemetry: string[];
  investigationSteps: string[];
  remediationPlan: string[];
  serviceImpact: string;
  rollbackInstructions: string[];
  verificationInstructions: string[];
}

export interface VerificationCheck {
  id: string;
  label: string;
  status: 'pass' | 'fail' | 'warn';
  detail: string;
}

export interface RemediationDiff {
  targetResource: string;
  beforeState: string;
  afterState: string;
  status: 'verified_fixed' | 'unchanged_active' | 'pending_verification';
}

/** Continuous Monitoring & Automatic Recovery Verification Result (PRD §5). */
export interface RecoveryVerification {
  alertId: string;
  hostId: string;
  outcome: 'resolved' | 'still_active' | 'reopened' | 'unverified';
  verifiedAt: ISODate;
  observationWindowMin: number;
  summary: string;
  checks: VerificationCheck[];
  remediationDiff?: RemediationDiff[];
}

export interface KillChainStage {
  stage: string;
  mitreTactic: string;
  status: 'observed' | 'current_trigger' | 'not_observed';
  alertIds: string[];
  summary: string;
  timestamp?: ISODate | null;
}

export interface BlastRadius {
  sourceIps: string[];
  targetUsers: string[];
  affectedFiles: string[];
  executedCommands: string[];
  targetHost: string;
  relatedAlertIds: string[];
  impactScope: string;
}

export interface AlertContext {
  alertId: string;
  hostId: string;
  killChain: KillChainStage[];
  blastRadius: BlastRadius;
}

export interface SignedEvidenceBundle {
  bundleId: string;
  alertId: string;
  hostId: string;
  ruleId: string;
  severity: string;
  exportedAt: ISODate;
  hashAlgorithm: string;
  manifestSha256: string;
  events: Array<{
    eventId: string;
    eventTimestamp?: string | null;
    sourceId?: string | null;
    eventType?: string | null;
    citationRole: string;
    sourceIp?: string | null;
    userName?: string | null;
    message: string;
    sha256Hash: string;
  }>;
}

export interface AiRoleKeyStatus {
  roleId: string;
  roleName: string;
  keySlot: string;
  keyMasked: string;
  configured: boolean;
  model: string;
  purpose: string;
  failoverSlots: string[];
}

export interface IncidentReplayStep {
  step: number;
  ts: ISODate;
  phase: 'reconnaissance' | 'trigger' | 'detection' | 'investigation' | 'verification';
  title: string;
  detail: string;
  source: string;
  actorOrIp?: string;
  eventId?: string;
}

/** Chronological Incident Replay (PRD §6). */
export interface IncidentReplay {
  alertId: string;
  hostId: string;
  hostname: string;
  ruleId: string;
  severity: Severity;
  incidentStatus: string;
  steps: IncidentReplayStep[];
  telemetryLimitations: string[];
}

/** Ingestion pipeline health metrics per source (Feature 5). */
export interface PipelineSourceHealth {
  sourceId: SourceId;
  sourceName: string;
  path: string;
  status: 'healthy' | 'lagging' | 'stalled';
  lastReceivedAt: ISODate;
  ingestionRatePerMin: number;
  totalEventsToday: number;
  activeGaps: number;
}

export interface SecuritySummary {
  totalChecks: number;
  passed: number;
  failed: number;
  warning: number;
  notApplicable: number;
  error: number;
  totalHosts: number;
  lastCheckedAt?: string | null;
  criticalFails: number;
  highFails: number;
  mediumFails: number;
  lowFails: number;
}

export interface SecurityCheckRun {
  id: string;
  hostId: string;
  status: string;
  totalChecks: number;
  passedChecks: number;
  failedChecks: number;
  warningChecks: number;
  errorChecks: number;
  checkerVersion: string;
  summary: Record<string, any>;
  startedAt: ISODate;
  completedAt?: ISODate | null;
}

export type EvidenceStatus = 'active' | 'expired' | 'stopped';

export interface EvidenceSession {
  id: string;
  hostId: string;
  status: EvidenceStatus;
  startedAt: ISODate;
  expiresAt: ISODate;
  endedAt: ISODate | null;
  startedBy: string;
  reason: string;
  dataTypes: string[];
  itemCount: number;
  linkedAlertId?: string;
}

export type ReportStatus = 'completed' | 'pending' | 'failed';
export type ReportType = 'daily' | 'incident';

export interface Report {
  id: string;
  type: ReportType;
  title: string;
  hostIds: string[];
  periodStart: ISODate;
  periodEnd: ISODate;
  status: ReportStatus;
  requestedAt: ISODate;
  completedAt?: ISODate;
  pages?: number;
  sizeKb?: number;
  alertCount?: number;
  findingCount?: number;
  gapCount?: number;
  aiExecutiveSummary?: string;
  aiKeySlot?: string;
  error?: string;
}

/** Backend-level component health (shown in Settings → System). */
export interface SystemStatus {
  collector: 'ok' | 'degraded' | 'unavailable';
  rulesEngine: 'ok' | 'degraded' | 'unavailable';
  aiProvider: 'ok' | 'degraded' | 'unavailable';
  aiProviderNote?: string;
  checkedAt: ISODate;
}

export type TimelineItem =
  | { kind: 'event'; ts: ISODate; event: NormalizedEvent }
  | { kind: 'alert'; ts: ISODate; alert: Alert }
  | { kind: 'gap'; ts: ISODate; gap: TelemetryGap };

/* ========================================================================= */
/* Prioritas 5: AI Security Analysis & Incident Investigation Domain Types   */
/* ========================================================================= */

export type IncidentStatus = 'open' | 'investigating' | 'mitigated' | 'resolved' | 'closed' | 'false_positive';
export type IncidentSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface IncidentRiskFactor {
  name: string;
  factorId?: string;
  weight: number;
  contribution: number;
  category?: string;
  description: string;
  supportingEvidenceIds?: string[];
}

export interface AIAnalysisRecord {
  id: string;
  incidentId: string;
  provider: string;
  model: string;
  state: 'pending' | 'ready' | 'failed';
  threatClassification: string;
  executiveSummary: string;
  attackScenario: string;
  facts?: Array<{ evidence_id: string; fact: string; timestamp?: string }>;
  inferences?: Array<{ statement: string; supporting_evidence_ids: string[]; rationale: string }>;
  hypotheses?: Array<{ statement: string; status: string; investigation_step: string }>;
  unknownItems?: Array<{ data_gap: string; impact: string }>;
  keyObservations: Array<{
    observation: string;
    evidenceIds: string[];
    confidence: number;
  }>;
  recommendedActions: Array<{
    priority: number;
    action: string;
    rationale: string;
  }>;
  unknowns: string[];
  riskScore: number;
  riskLevel: IncidentSeverity;
  tokensUsed?: number;
  latencyMs?: number;
  promptSanitized?: boolean;
  storageBackend?: string;
  createdAt: ISODate;
  error?: string | null;
}

export interface Incident {
  id: string;
  title: string;
  hostId: string;
  hostname?: string;
  primaryAlertId: string;
  status: IncidentStatus;
  severity: IncidentSeverity;
  riskScore: number;
  riskLevel: IncidentSeverity;
  alertCount: number;
  evidenceCount: number;
  detectedAt: ISODate;
  resolvedAt?: ISODate | null;
  correlationScenario?: string;
  correlationReason?: string;
  storageBackend?: string;
  provenance?: 'synthetic_benchmark' | 'controlled_operational_test' | 'genuine_host_telemetry';
  sourceIp?: string | null;
  targetUser?: string | null;
  sourceCategory?: string;
  sourceLabel?: string;
  threatActorContext?: string;
  riskFactors?: IncidentRiskFactor[];
  alerts?: Alert[];
  latestAnalysis?: AIAnalysisRecord | null;
}

export interface IncidentTimelineItem {
  id: string;
  incidentId: string;
  timestamp: ISODate;
  entryType: 'alert' | 'event' | 'action' | 'ai_analysis' | 'status_change';
  title: string;
  description: string;
  severity?: IncidentSeverity | null;
  source?: string | null;
  referenceId?: string | null;
  metadata?: Record<string, any>;
}

export interface IncidentSummary {
  totalIncidents: number;
  openIncidents: number;
  investigatingIncidents: number;
  resolvedIncidents: number;
  criticalIncidents: number;
  highIncidents: number;
  mediumIncidents: number;
  lowIncidents: number;
  avgRiskScore: number;
  storageBackend: string;
}

export interface AIHealthStatus {
  status: 'ok' | 'degraded' | 'unavailable';
  activeProvider: string;
  model: string;
  keyAvailable: boolean;
  reachable?: boolean;
  analysisStatus?: string;
  offlineFallbackReady: boolean;
  providersConfigured: string[];
}



export type RemediationMode = 'read_only' | 'approval' | 'auto_risk_accepted';

export interface RemediationPolicy {
  mode: RemediationMode;
  risk_accepted: boolean;
  updated_by: string;
  updated_at: string;
}

export interface RemediationProposal {
  playbook_id: string;
  agent_slot: 'AEGIS1' | 'AEGIS2';
  title_en: string;
  title_id: string;
  command: string;
  rollback_command: string;
  anti_lockout_safe: boolean;
  anti_lockout_reason_en: string;
  anti_lockout_reason_id: string;
  service_impact_en: string;
  service_impact_id: string;
  host_id: string;
}

export interface RemediationExecution {
  id: string;
  target_type: 'alert' | 'finding';
  target_id: string;
  playbook_id: string;
  agent_slot: string;
  command: string;
  rollback_command: string;
  status: 'executed' | 'rolled_back' | 'blocked_guardrail';
  executed_by: string;
  executed_at: string;
  rolled_back_at: string | null;
  risk_accepted: boolean;
  output: string;
}

export interface RemediationProposalsBundle {
  policy: RemediationPolicy;
  proposals: RemediationProposal[];
  executions: RemediationExecution[];
}
