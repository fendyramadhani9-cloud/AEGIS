import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useI18n } from '../lib/i18n';
import {
  Activity,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  CircleDashed,
  ClipboardCheck,
  Copy,
  Download,
  FileCode,
  History,
  Layers,
  MessageSquare,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  User,
} from 'lucide-react';
import type {
  Alert,
  AlertContext,
  AlertGrouping,
  EvidenceProvenance,
  EvidenceSession,
  Finding,
  HandoffDocument,
  Host,
  IncidentReplay,
  InvestigationStatus,
  OperatorAuditLog,
  PipelineSourceHealth,
  RecoveryVerification,
  RemediationMode,
  RemediationProposalsBundle,
  RuleLogic,
  TelemetryGap,
} from '../data/types';
import { actions, api, hostName } from '../data/api';
import {
  agentStatusMeta,
  confidenceMeta,
  findingStatusMeta,
  investigationStatusMeta,
  severityMeta,
  sourceLabel,
} from '../lib/status';
import { countdown, duration, useTimeFormat } from '../lib/time';
import { useNow } from '../lib/hooks';
import { Badge, Button, Group, Row, Tag } from './ui';

/* ---------------- Alert & finding rows ---------------- */

export function AlertRow({ alert, showHost = true }: { alert: Alert; showHost?: boolean }) {
  const { when } = useTimeFormat();
  const sev = severityMeta[alert.severity];
  const conf = alert.confidence ? confidenceMeta[alert.confidence] : undefined;
  const inv = alert.investigationStatus ? investigationStatusMeta[alert.investigationStatus] : undefined;
  const isGrouped = alert.grouping && alert.grouping.count > 1;

  return (
    <Row
      to={`/alerts/${alert.id}`}
      tone={sev.tone}
      title={alert.title}
      subtitle={
        <span className="row-sub-badges">
          <Badge meta={sev} size="sm" variant="plain" />
          {conf && <Badge meta={conf} size="sm" variant="soft" />}
          {inv && <Badge meta={inv} size="sm" variant="plain" />}
          {isGrouped && <span className="group-count-pill">{alert.grouping!.count} occurrences</span>}
          <Tag>{alert.ruleId}</Tag>
        </span>
      }
      meta={
        <>
          {showHost && <span className="mono">{hostName(alert.hostId)}</span>}
          {showHost && <span aria-hidden>·</span>}
          <span>{when(alert.detectedAt)}</span>
        </>
      }
    />
  );
}

export function FindingRow({ finding, showHost = true }: { finding: Finding; showHost?: boolean }) {
  const { when } = useTimeFormat();
  const status =
    finding.status === 'fail'
      ? { ...severityMeta[finding.severity], label: `Failed · ${severityMeta[finding.severity].label}` }
      : findingStatusMeta[finding.status];
  return (
    <Row
      to={`/findings/${finding.id}`}
      tone={finding.status === 'fail' ? severityMeta[finding.severity].tone : undefined}
      title={finding.title}
      subtitle={
        <>
          <Badge meta={status} size="sm" variant="plain" />
          <Tag>{finding.checkId}</Tag>
        </>
      }
      meta={
        <>
          {showHost && <span className="mono">{hostName(finding.hostId)}</span>}
          {showHost && <span aria-hidden>·</span>}
          <span>checked {when(finding.checkedAt)}</span>
        </>
      }
    />
  );
}

/* ---------------- Host row ---------------- */

export function HostRow({
  host,
  alertCount,
  failedChecks,
  openGaps,
}: {
  host: Host;
  alertCount: number;
  failedChecks: number;
  openGaps: number;
}) {
  const { when } = useTimeFormat();
  const st = agentStatusMeta[host.agentStatus];
  const parts: string[] = [];
  if (alertCount) parts.push(`${alertCount} alert${alertCount > 1 ? 's' : ''}`);
  if (failedChecks) parts.push(`${failedChecks} failed check${failedChecks > 1 ? 's' : ''}`);
  if (openGaps) parts.push(`${openGaps} open gap${openGaps > 1 ? 's' : ''}`);
  return (
    <Row
      to={`/hosts/${host.id}`}
      title={<span className="mono">{host.hostname}</span>}
      subtitle={<Badge meta={st} size="sm" variant="plain" />}
      meta={
        <>
          <span>{host.lastDataAt ? `Last data ${when(host.lastDataAt)}` : 'No data received'}</span>
          {parts.length > 0 && (
            <>
              <span aria-hidden>·</span>
              <span>{parts.join(' · ')}</span>
            </>
          )}
        </>
      }
    />
  );
}

/* ---------------- Telemetry gap ---------------- */

export function GapRow({ gap, showHost = true }: { gap: TelemetryGap; showHost?: boolean }) {
  const { when, dateTime } = useTimeFormat();
  const ongoing = gap.end === null;
  const len = new Date(gap.end ?? Date.now()).getTime() - new Date(gap.start).getTime();
  const target = showHost ? `/hosts/${gap.hostId}?tab=sources` : `/timeline?host=${gap.hostId}`;
  return (
    <Row
      to={target}
      leading={<CircleDashed className="gap-icon" aria-hidden />}
      title={
        <>
          {showHost && <span className="mono">{hostName(gap.hostId)}</span>}
          {showHost && ' · '}
          {sourceLabel[gap.source]}
        </>
      }
      subtitle={
        ongoing ? (
          <span>
            <strong className="text-warning">Ongoing</strong> · no data since {when(gap.start)}
          </span>
        ) : (
          <span>
            {duration(len)} missing · {dateTime(gap.start)}
          </span>
        )
      }
      meta={<span className="clamp-2">{gap.reason}</span>}
    />
  );
}

/** Hatched block used inline (timeline, alert detail). */
export function GapBlock({ gap, compact }: { gap: TelemetryGap; compact?: boolean }) {
  const { time, date } = useTimeFormat();
  const ongoing = gap.end === null;
  const len = new Date(gap.end ?? Date.now()).getTime() - new Date(gap.start).getTime();
  return (
    <div className="gap-block" role="note">
      <div className="gap-block__head">
        <CircleDashed aria-hidden />
        <strong>No data collected</strong>
        <span className="gap-block__src">
          {sourceLabel[gap.source]} · {ongoing ? 'ongoing' : duration(len)}
        </span>
      </div>
      <p className="gap-block__range mono">
        {date(gap.start)} {time(gap.start)} → {ongoing ? 'now' : time(gap.end!)}
      </p>
      {!compact && <p className="gap-block__reason">{gap.reason}</p>}
      <p className="gap-block__fine">
        Events in this window are unknown. AEGIS cannot recover data that was never collected.
      </p>
    </div>
  );
}

/* ---------------- Evidence Mode banner ---------------- */

export function EvidenceBanner({ session }: { session: EvidenceSession }) {
  const now = useNow(1000);
  const total = new Date(session.expiresAt).getTime() - new Date(session.startedAt).getTime();
  const left = new Date(session.expiresAt).getTime() - now;
  const pct = Math.max(0, Math.min(100, (left / total) * 100));
  return (
    <Link to="/evidence" className="evidence-banner">
      <span className="evidence-banner__icon">
        <Radio aria-hidden />
      </span>
      <span className="evidence-banner__body">
        <span className="evidence-banner__title">Emergency Evidence Mode active</span>
        <span className="evidence-banner__meta">
          <span className="mono">{hostName(session.hostId)}</span> · ends automatically in{' '}
          <span className="mono">{countdown(left)}</span>
        </span>
        <span
          className="liquid-track"
          role="progressbar"
          aria-label="Time remaining"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(pct)}
        >
          <span className="liquid-track__fill" style={{ width: `${pct}%` }} />
        </span>
      </span>
    </Link>
  );
}

/* ---------------- 1. Evidence Provenance Card ---------------- */

export function ProvenanceCard({ provenance }: { provenance?: EvidenceProvenance }) {
  const { dateTime } = useTimeFormat();
  if (!provenance) return null;

  return (
    <div className="provenance-card">
      <div className="provenance-card__header">
        <Terminal className="provenance-icon" aria-hidden />
        <span className="provenance-title">Evidence Provenance (Jejak Bukti Asal)</span>
      </div>
      <div className="provenance-grid">
        <div className="provenance-item">
          <span className="provenance-label">Log Source File:</span>
          <span className="provenance-value mono">{provenance.logFilePath}</span>
        </div>
        <div className="provenance-item">
          <span className="provenance-label">Ingestion Daemon:</span>
          <span className="provenance-value mono">{provenance.collector}</span>
        </div>
        <div className="provenance-item">
          <span className="provenance-label">Parser Grammar:</span>
          <span className="provenance-value mono">{provenance.parser}</span>
        </div>
        <div className="provenance-item">
          <span className="provenance-label">Ingested Timestamp:</span>
          <span className="provenance-value mono">{dateTime(provenance.ingestedAt)}</span>
        </div>
        {provenance.integrityHash && (
          <div className="provenance-item provenance-item--full">
            <span className="provenance-label">Cryptographic Hash:</span>
            <span className="provenance-value mono provenance-hash">{provenance.integrityHash}</span>
          </div>
        )}
      </div>
      <p className="provenance-note">
        Verifiable raw telemetry captured from disk buffer prior to alert generation.
      </p>
    </div>
  );
}

/* ---------------- 2. Transparent Rule Logic Card ---------------- */

export function RuleLogicCard({ ruleLogic }: { ruleLogic?: RuleLogic }) {
  if (!ruleLogic) return null;

  return (
    <div className="rule-logic-card">
      <div className="rule-logic-header">
        <div className="rule-logic-title-group">
          <FileCode className="rule-logic-icon" aria-hidden />
          <h3 className="rule-logic-title">{ruleLogic.ruleName} ({ruleLogic.ruleId})</h3>
        </div>
        {ruleLogic.mitreAttackId && (
          <span className="mitre-badge" title={ruleLogic.mitreAttackName}>
            MITRE {ruleLogic.mitreAttackId} · {ruleLogic.mitreAttackName}
          </span>
        )}
      </div>

      <div className="rule-logic-body">
        <div className="rule-condition-box">
          <span className="rule-condition-label">Deterministic Rule Equation:</span>
          <code className="rule-code">{ruleLogic.condition}</code>
        </div>
        <div className="rule-observed-box">
          <span className="rule-condition-label">Observed Telemetry Trigger:</span>
          <p className="rule-observed-text">{ruleLogic.observed}</p>
        </div>
        <p className="rule-rationale">
          <strong>Security Rationale:</strong> {ruleLogic.rationale}
        </p>
      </div>
    </div>
  );
}

/* ---------------- 3. Alert Grouping / Deduplication Card ---------------- */

export function AlertGroupingCard({ grouping }: { grouping?: AlertGrouping }) {
  const [expanded, setExpanded] = useState(false);
  const { dateTime } = useTimeFormat();
  if (!grouping || grouping.count <= 1) return null;

  return (
    <div className="grouping-card">
      <div className="grouping-header">
        <div className="grouping-title-group">
          <Layers className="grouping-icon" aria-hidden />
          <div>
            <strong className="grouping-title">
              {grouping.count} Events Aggregated (Deduplication Group)
            </strong>
            <p className="grouping-subtext">
              Repeated triggers from identical pattern grouped into this single incident to avoid alert fatigue.
            </p>
          </div>
        </div>
        <button
          type="button"
          className="btn btn--sm btn--secondary grouping-toggle-btn"
          onClick={() => setExpanded(!expanded)}
          aria-expanded={expanded}
        >
          {expanded ? <ChevronUp aria-hidden /> : <ChevronDown aria-hidden />}
          <span>{expanded ? 'Hide Events' : 'View Raw Events'}</span>
        </button>
      </div>

      <div className="grouping-meta-grid">
        <div className="grouping-meta-item">
          <span>First Observed:</span>
          <strong className="mono">{dateTime(grouping.firstSeenAt)}</strong>
        </div>
        <div className="grouping-meta-item">
          <span>Last Observed:</span>
          <strong className="mono">{dateTime(grouping.lastSeenAt)}</strong>
        </div>
        {grouping.targetEntity && (
          <div className="grouping-meta-item">
            <span>Target Entity:</span>
            <strong className="mono">{grouping.targetEntity}</strong>
          </div>
        )}
        {grouping.sourceEntity && (
          <div className="grouping-meta-item">
            <span>Source Origin:</span>
            <strong className="mono">{grouping.sourceEntity}</strong>
          </div>
        )}
      </div>

      {expanded && (
        <div className="grouping-raw-list">
          <span className="grouping-raw-header">Sample Event IDs in Window:</span>
          <div className="grouping-raw-chips">
            {grouping.sampleEventIds.map((eid) => (
              <span key={eid} className="tag mono">
                event:{eid}
              </span>
            ))}
            <span className="tag tag--muted">+{grouping.count - grouping.sampleEventIds.length} more in log buffer</span>
          </div>
        </div>
      )}
    </div>
  );
}

/* ---------------- 4. Manual Investigation Workflow Card ---------------- */

export function InvestigationWorkflowCard({
  alert,
  onUpdated,
}: {
  alert: Alert;
  onUpdated?: () => void;
}) {
  const { dateTime } = useTimeFormat();
  const [status, setStatus] = useState<InvestigationStatus>(alert.investigationStatus || 'new');
  const [noteText, setNoteText] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const currentMeta = investigationStatusMeta[status] ?? investigationStatusMeta.new;

  const handleUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    await actions.updateInvestigation({
      alertId: alert.id,
      status,
      note: noteText,
      author: 'ops-admin',
    });
    setSubmitting(false);
    setNoteText('');
    onUpdated?.();
  };

  return (
    <div className="investigation-workflow-card">
      <div className="investigation-workflow-head">
        <div className="investigation-workflow-title">
          <User className="workflow-icon" aria-hidden />
          <span>Investigation Workflow (Manual Status & Notes)</span>
        </div>
        <Badge meta={currentMeta} />
      </div>

      <form onSubmit={handleUpdate} className="investigation-workflow-form">
        <div className="investigation-status-row">
          <label className="field__label" htmlFor={`status-select-${alert.id}`}>
            Investigation Status:
          </label>
          <div className="investigation-status-select-wrap">
            <select
              id={`status-select-${alert.id}`}
              className="select-input"
              value={status}
              onChange={(e) => setStatus(e.target.value as InvestigationStatus)}
            >
              <option value="new">New (Unreviewed)</option>
              <option value="investigating">Investigating (In Progress)</option>
              <option value="resolved">Resolved (Mitigated / Confirmed)</option>
              <option value="false_positive">False Positive (Authorized Activity)</option>
              <option value="reopened">Reopened (Recurrence Detected)</option>
              <option value="unverified">Unverified (Telemetry Gap / Pending)</option>
            </select>
          </div>
        </div>

        <div className="investigation-note-row">
          <label className="field__label" htmlFor={`note-text-${alert.id}`}>
            Add Operator Note:
          </label>
          <textarea
            id={`note-text-${alert.id}`}
            className="input-textarea"
            rows={2}
            placeholder="Record triage findings, firewall ticket #, or reason for status change…"
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
          />
        </div>

        <div className="investigation-form-actions">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            disabled={submitting || (status === alert.investigationStatus && !noteText.trim())}
          >
            {submitting ? 'Updating…' : 'Record Investigation Update'}
          </Button>
        </div>
      </form>

      {alert.investigationNotes && alert.investigationNotes.length > 0 && (
        <div className="investigation-history">
          <span className="investigation-history-title">
            <MessageSquare size={13} aria-hidden /> Operator Audit Trail ({alert.investigationNotes.length})
          </span>
          <div className="investigation-notes-list">
            {alert.investigationNotes.map((n) => (
              <div key={n.id} className="investigation-note-item">
                <div className="investigation-note-meta">
                  <span className="note-author mono">{n.author}</span>
                  <span className="note-time">{dateTime(n.ts)}</span>
                  {n.statusTransition && (
                    <span className="note-transition">
                      → {investigationStatusMeta[n.statusTransition]?.label ?? n.statusTransition}
                    </span>
                  )}
                </div>
                <p className="note-text">{n.note}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* ---------------- 5. Pipeline Health Widget ---------------- */

export function PipelineHealthWidget({ health }: { health: PipelineSourceHealth[] }) {
  const { when } = useTimeFormat();

  return (
    <div className="pipeline-health-widget">
      <div className="pipeline-health-header">
        <Activity className="pipeline-icon" aria-hidden />
        <span className="pipeline-title">Telemetry Pipeline Health & Stream Ingestion</span>
      </div>

      <div className="pipeline-sources-grid">
        {health.map((s) => {
          const isHealthy = s.status === 'healthy';
          const isLagging = s.status === 'lagging';
          return (
            <div key={s.sourceId} className={`pipeline-source-card status-${s.status}`}>
              <div className="pipeline-source-top">
                <span className={`pipeline-dot ${isHealthy ? 'is-ok' : isLagging ? 'is-warn' : 'is-error'}`} />
                <strong className="pipeline-source-name">{s.sourceName}</strong>
              </div>
              <p className="pipeline-source-path mono">{s.path}</p>
              <div className="pipeline-source-stats">
                <span>Last data: <strong>{when(s.lastReceivedAt)}</strong></span>
                <span>Rate: <strong>{s.ingestionRatePerMin} eps</strong></span>
                <span>Today: <strong>{s.totalEventsToday.toLocaleString()}</strong></span>
              </div>
              {s.activeGaps > 0 && (
                <div className="pipeline-gap-warning">
                  <CircleDashed size={12} aria-hidden />
                  <span>{s.activeGaps} active telemetry gap detected</span>
                </div>
              )}
            </div>
          );
        })}
      </div>

      <p className="pipeline-honesty-note">
        <ShieldAlert size={14} aria-hidden />
        <span>
          <strong>Pipeline Integrity Principle:</strong> An absence of alerts does not guarantee security if any telemetry source is lagging or interrupted.
        </span>
      </p>
    </div>
  );
}

/* ---------------- 6. Operator Action Audit Trail ---------------- */

export function AuditLogList({ logs }: { logs: OperatorAuditLog[] }) {
  const { dateTime } = useTimeFormat();

  return (
    <Group>
      {logs.map((log) => (
        <Row
          key={log.id}
          leading={<CheckCircle2 className="row-icon tone-healthy" aria-hidden />}
          title={log.summary}
          subtitle={
            <>
              <Tag>{log.action.replace('_', ' ')}</Tag>
              <span className="mono">{log.targetId}</span>
            </>
          }
          meta={
            <>
              <span className="mono">by {log.actor}</span>
              <span aria-hidden>·</span>
              <span>{dateTime(log.ts)}</span>
            </>
          }
        />
      ))}
    </Group>
  );
}

/* ---------------- 8. AI Investigation & Remediation Handoff Card (PRD §4) ---------------- */

export function HandoffCard({ alertId }: { alertId: string }) {
  const { lang, tr } = useI18n();
  const [handoff, setHandoff] = useState<HandoffDocument | null>(null);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [showRaw, setShowRaw] = useState(false);

  const handleGenerate = async () => {
    setLoading(true);
    try {
      const doc = await api.handoff(alertId);
      setHandoff(doc);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (handoff) {
      void handleGenerate();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);

  const handleCopy = async () => {
    if (!handoff) return;
    await navigator.clipboard.writeText(handoff.markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    if (!handoff) return;
    const blob = new Blob([handoff.markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = handoff.filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="provenance-card">
      <div className="provenance-header">
        <div className="provenance-title">
          <FileCode className="provenance-icon" aria-hidden />
          <span>{tr('AI Investigation & Remediation Handoff (.md)', 'Handoff Investigasi & Remediasi AI (.md)')}</span>
        </div>
        <Button variant="primary" size="sm" onClick={handleGenerate} disabled={loading}>
          {loading
            ? tr('Generating…', 'Membuat…')
            : handoff
              ? tr('Regenerate Handoff', 'Buat Ulang Handoff')
              : tr('Generate Handoff Prompt', 'Buat Prompt Handoff')}
        </Button>
      </div>

      <p className="prose muted" style={{ fontSize: '0.82rem', marginTop: '0.35rem' }}>
        {tr(
          'Generates a portable, context-rich Markdown prompt separating confirmed facts from hypotheses, with read-only verification commands, service impact, and rollback instructions for external AI coding agents.',
          'Menghasilkan prompt Markdown portabel kaya konteks yang memisahkan fakta terkonfirmasi dari hipotesis, lengkap dengan perintah verifikasi read-only, dampak layanan, dan instruksi rollback untuk agen AI eksternal.',
        )}
      </p>

      {handoff && (
        <div style={{ marginTop: '0.85rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
            <Button variant="secondary" size="sm" icon={copied ? ClipboardCheck : Copy} onClick={handleCopy}>
              {copied ? tr('Copied Markdown!', 'Markdown Tersalin!') : tr('Copy Prompt', 'Salin Prompt')}
            </Button>
            <Button variant="secondary" size="sm" icon={Download} onClick={handleDownload}>
              {tr('Download', 'Unduh')} {handoff.filename}
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setShowRaw((v) => !v)}>
              {showRaw ? tr('Show Structured View', 'Tampilan Terstruktur') : tr('Preview Raw .md', 'Pratinjau .md Mentah')}
            </Button>
          </div>

          {showRaw ? (
            <pre
              className="mono"
              style={{
                fontSize: '0.75rem',
                padding: '0.75rem',
                borderRadius: '8px',
                background: 'var(--color-surface-sunken)',
                border: '1px solid var(--color-border-subtle)',
                overflowX: 'auto',
                maxHeight: '340px',
                whiteSpace: 'pre-wrap',
              }}
            >
              {handoff.markdown}
            </pre>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', fontSize: '0.82rem' }}>
              <div>
                <strong style={{ color: 'var(--status-healthy-fg)' }}>
                  {tr('Confirmed Facts', 'Fakta Terkonfirmasi')} ({handoff.confirmedFacts.length})
                </strong>
                <ul style={{ margin: '0.25rem 0 0 1.1rem', padding: 0 }}>
                  {handoff.confirmedFacts.map((f, i) => (
                    <li key={i}>{f}</li>
                  ))}
                </ul>
              </div>
              <div>
                <strong style={{ color: 'var(--status-warning-fg)' }}>
                  {tr('Unverified Hypotheses (Require Verification)', 'Hipotesis Belum Terverifikasi (Perlu Verifikasi)')}
                </strong>
                <ul style={{ margin: '0.25rem 0 0 1.1rem', padding: 0 }}>
                  {handoff.unverifiedHypotheses.map((h, i) => (
                    <li key={i}>{h}</li>
                  ))}
                </ul>
              </div>
              <div>
                <strong>{tr('Read-Only Investigation Commands', 'Perintah Investigasi Read-Only')}</strong>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', marginTop: '0.25rem' }}>
                  {handoff.investigationSteps.map((cmd, i) => (
                    <code key={i} className="mono" style={{ padding: '0.25rem 0.5rem', background: 'var(--color-surface-sunken)', borderRadius: '4px' }}>
                      {cmd}
                    </code>
                  ))}
                </div>
              </div>
              <div>
                <strong>Safe Remediation Plan & Rollback (Requires Engineer Approval)</strong>
                <ul style={{ margin: '0.25rem 0 0 1.1rem', padding: 0 }}>
                  {handoff.remediationPlan.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
                <p className="muted" style={{ marginTop: '0.25rem' }}>
                  <strong>Impact:</strong> {handoff.serviceImpact}
                </p>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ---------------- 9. Automatic Recovery Verification Card (PRD §5) ---------------- */

export function RecoveryVerificationCard({ alertId }: { alertId: string }) {
  const { dateTime } = useTimeFormat();
  const [result, setResult] = useState<RecoveryVerification | null>(() => api.verification(alertId));
  const [verifying, setVerifying] = useState(false);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await actions.verifyRecovery(alertId);
      setResult(res);
    } finally {
      setVerifying(false);
    }
  };

  const outcomeTone =
    result?.outcome === 'resolved'
      ? 'healthy'
      : result?.outcome === 'still_active' || result?.outcome === 'reopened'
        ? 'critical'
        : 'warning';

  return (
    <div className="provenance-card">
      <div className="provenance-header">
        <div className="provenance-title">
          <ShieldCheck className="provenance-icon" aria-hidden />
          <span>Continuous Monitoring & Auto-Recovery Verification</span>
        </div>
        <Button variant="secondary" size="sm" icon={RefreshCw} onClick={handleVerify} disabled={verifying}>
          {verifying ? 'Verifying…' : 'Verify Recovery'}
        </Button>
      </div>

      {!result ? (
        <p className="prose muted" style={{ fontSize: '0.82rem', marginTop: '0.35rem' }}>
          Re-evaluates the triggering rule, inspects post-alert host events, and verifies telemetry stream continuity. Offline agents or missing logs are never treated as proof of recovery.
        </p>
      ) : (
        <div style={{ marginTop: '0.75rem', display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem' }}>
            <Badge
              meta={{
                label: `Outcome: ${result.outcome.replace('_', ' ').toUpperCase()}`,
                tone: outcomeTone,
                icon: ShieldCheck,
              }}
            />
            <span className="muted mono" style={{ fontSize: '0.75rem' }}>
              Checked {dateTime(result.verifiedAt)}
            </span>
          </div>
          <p className="prose" style={{ fontSize: '0.84rem' }}>{result.summary}</p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
            {result.checks.map((c) => (
              <div
                key={c.id}
                style={{
                  padding: '0.45rem 0.65rem',
                  borderRadius: '6px',
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.8rem',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 600 }}>
                  <span>{c.label}</span>
                  <span
                    className="mono"
                    style={{
                      color:
                        c.status === 'pass'
                          ? 'var(--status-healthy-fg)'
                          : c.status === 'fail'
                            ? 'var(--status-critical-fg)'
                            : 'var(--status-warning-fg)',
                    }}
                  >
                    {c.status.toUpperCase()}
                  </span>
                </div>
                <p className="muted" style={{ margin: '0.15rem 0 0', fontSize: '0.77rem' }}>{c.detail}</p>
              </div>
            ))}
          </div>

          {result.remediationDiff && result.remediationDiff.length > 0 && (
            <div style={{ marginTop: '0.4rem' }}>
              <strong style={{ fontSize: '0.78rem', display: 'block', marginBottom: '0.35rem' }}>
                Before vs. After Remediation Diff
              </strong>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                {result.remediationDiff.map((diff, idx) => (
                  <div
                    key={idx}
                    style={{
                      padding: '0.55rem 0.7rem',
                      borderRadius: '6px',
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border-subtle)',
                      fontSize: '0.78rem',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.35rem', fontWeight: 600 }}>
                      <span className="mono">{diff.targetResource}</span>
                      <Tag>{diff.status.replace('_', ' ')}</Tag>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                      <div
                        style={{
                          padding: '0.4rem 0.55rem',
                          borderRadius: '4px',
                          background: 'rgba(239, 68, 68, 0.08)',
                          borderLeft: '3px solid var(--status-critical-fg)',
                        }}
                      >
                        <div className="mono muted" style={{ fontSize: '0.7rem' }}>BEFORE (TRIGGER STATE)</div>
                        <div style={{ marginTop: '0.15rem' }}>{diff.beforeState}</div>
                      </div>
                      <div
                        style={{
                          padding: '0.4rem 0.55rem',
                          borderRadius: '4px',
                          background:
                            diff.status === 'verified_fixed'
                              ? 'rgba(34, 197, 94, 0.08)'
                              : 'rgba(245, 158, 11, 0.08)',
                          borderLeft:
                            diff.status === 'verified_fixed'
                              ? '3px solid var(--status-healthy-fg)'
                              : '3px solid var(--status-warning-fg)',
                        }}
                      >
                        <div className="mono muted" style={{ fontSize: '0.7rem' }}>AFTER (POST-REMEDIATION)</div>
                        <div style={{ marginTop: '0.15rem' }}>{diff.afterState}</div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ---------------- 10. Incident Replay Card (PRD §6) ---------------- */

export function IncidentReplayCard({ replay }: { replay: IncidentReplay }) {
  const { time } = useTimeFormat();

  return (
    <div className="provenance-card">
      <div className="provenance-header">
        <div className="provenance-title">
          <History className="provenance-icon" aria-hidden />
          <span>Incident Replay (Chronological Reconstruction)</span>
        </div>
        <Tag>{replay.steps.length} steps</Tag>
      </div>

      <div style={{ marginTop: '0.75rem', display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
        {replay.steps.map((s) => (
          <div
            key={s.step}
            style={{
              display: 'flex',
              gap: '0.65rem',
              padding: '0.5rem 0.65rem',
              borderRadius: '6px',
              background: 'var(--color-surface-sunken)',
              borderLeft:
                s.phase === 'detection'
                  ? '3px solid var(--status-critical-fg)'
                  : s.phase === 'trigger'
                    ? '3px solid var(--status-warning-fg)'
                    : '3px solid var(--color-accent)',
            }}
          >
            <div className="mono muted" style={{ fontSize: '0.75rem', minWidth: '64px' }}>
              <div>#{s.step}</div>
              <div>{time(s.ts, true)}</div>
            </div>
            <div style={{ flex: 1, fontSize: '0.82rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                <strong>{s.title}</strong>
                <Tag>{s.phase}</Tag>
                {s.eventId && <span className="mono muted" style={{ fontSize: '0.73rem' }}>{s.eventId}</span>}
              </div>
              <p className="muted" style={{ margin: '0.2rem 0 0', fontSize: '0.79rem' }}>{s.detail}</p>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ---------------- 11. Multi-Stage Kill-Chain & Blast Radius Cards ---------------- */

export function KillChainCard({ context }: { context: AlertContext }) {
  const activeCount = context.killChain.filter((s) => s.status !== 'not_observed').length;

  return (
    <div className="provenance-card">
      <div className="provenance-header">
        <div className="provenance-title">
          <Layers className="provenance-icon" aria-hidden />
          <span>Multi-Stage Kill-Chain Correlation (MITRE ATT&CK)</span>
        </div>
        <Tag>{activeCount}/6 active stages</Tag>
      </div>
      <p className="prose muted" style={{ fontSize: '0.8rem', marginTop: '0.3rem' }}>
        {context.blastRadius.impactScope}
      </p>

      <div style={{ marginTop: '0.7rem', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(185px, 1fr))', gap: '0.5rem' }}>
        {context.killChain.map((st, idx) => {
          const isCurrent = st.status === 'current_trigger';
          const isObserved = st.status === 'observed';
          return (
            <div
              key={st.stage}
              style={{
                padding: '0.55rem 0.65rem',
                borderRadius: '6px',
                background: 'var(--color-surface-sunken)',
                border: isCurrent
                  ? '1px solid var(--status-critical-fg)'
                  : isObserved
                    ? '1px solid var(--status-warning-fg)'
                    : '1px solid var(--color-border-subtle)',
                opacity: st.status === 'not_observed' ? 0.68 : 1,
                fontSize: '0.78rem',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.25rem' }}>
                <strong style={{ fontSize: '0.8rem' }}>
                  {idx + 1}. {st.stage}
                </strong>
                <span
                  className="mono"
                  style={{
                    fontSize: '0.68rem',
                    fontWeight: 600,
                    color: isCurrent
                      ? 'var(--status-critical-fg)'
                      : isObserved
                        ? 'var(--status-warning-fg)'
                        : 'var(--color-text-tertiary)',
                  }}
                >
                  {isCurrent ? 'TRIGGER' : isObserved ? 'OBSERVED' : 'CLEAR'}
                </span>
              </div>
              <div className="mono muted" style={{ fontSize: '0.7rem', marginTop: '0.15rem' }}>
                {st.mitreTactic}
              </div>
              <p className="muted" style={{ margin: '0.3rem 0 0', fontSize: '0.75rem', lineHeight: 1.35 }}>
                {st.summary}
              </p>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function BlastRadiusCard({ context }: { context: AlertContext }) {
  const br = context.blastRadius;
  return (
    <div className="provenance-card">
      <div className="provenance-header">
        <div className="provenance-title">
          <ShieldAlert className="provenance-icon" aria-hidden />
          <span>Blast Radius & Affected Entities</span>
        </div>
        <Tag>{br.targetHost}</Tag>
      </div>

      <div className="provenance-grid" style={{ marginTop: '0.65rem' }}>
        <div className="provenance-item">
          <span className="provenance-label">Source IPs</span>
          <span className="provenance-value mono">
            {br.sourceIps.length > 0 ? br.sourceIps.join(', ') : 'Local / Console'}
          </span>
        </div>
        <div className="provenance-item">
          <span className="provenance-label">Target Users</span>
          <span className="provenance-value mono">
            {br.targetUsers.length > 0 ? br.targetUsers.join(', ') : 'system'}
          </span>
        </div>
        <div className="provenance-item">
          <span className="provenance-label">Touched Files / URIs</span>
          <span className="provenance-value mono">
            {br.affectedFiles.length > 0 ? br.affectedFiles.join(', ') : 'Auth / Journal stream only'}
          </span>
        </div>
        <div className="provenance-item">
          <span className="provenance-label">Correlated Host Alerts</span>
          <span className="provenance-value mono">
            {br.relatedAlertIds.length > 0 ? `${br.relatedAlertIds.length} related (${br.relatedAlertIds.slice(0, 3).join(', ')})` : 'None (isolated)'}
          </span>
        </div>
      </div>

      {br.executedCommands.length > 0 && (
        <div style={{ marginTop: '0.6rem', fontSize: '0.78rem' }}>
          <span className="provenance-label" style={{ display: 'block', marginBottom: '0.25rem' }}>
            Observed Privileged / Cron Commands
          </span>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
            {br.executedCommands.slice(0, 4).map((cmd, idx) => (
              <code
                key={idx}
                className="mono"
                style={{
                  padding: '0.25rem 0.5rem',
                  borderRadius: '4px',
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.75rem',
                }}
              >
                {cmd}
              </code>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}




/* ---------------- Permission-Gated Agent Remediation Card ---------------- */

export function RemediationActionCard({
  targetType,
  targetId,
}: {
  targetType: 'alert' | 'finding';
  targetId: string;
}) {
  const { lang, tr } = useI18n();
  const [bundle, setBundle] = useState<RemediationProposalsBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [acceptedMap, setAcceptedMap] = useState<Record<string, boolean>>({});
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const data = await api.remediationProposals(targetType, targetId);
      setBundle(data);
    } catch {
      setBundle(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetType, targetId]);

  const modeLabel = (m: RemediationMode) => {
    if (m === 'read_only') return tr('Level 0 · Read-Only (Hanya Saran)', 'Level 0 · Read-Only (Hanya Saran)');
    if (m === 'approval') return tr('Level 1 · Minta Izin (2 Langkah)', 'Level 1 · Minta Izin (2 Langkah)');
    return tr('Level 2 · Otomatis (Langsung Gas)', 'Level 2 · Otomatis (Langsung Gas)');
  };

  const handleExecute = async (playbookId: string) => {
    setErrorMsg(null);
    setBusyId(playbookId);
    try {
      await actions.executeRemediation(targetType, targetId, playbookId, Boolean(acceptedMap[playbookId]));
      await load();
    } catch (e) {
      setErrorMsg(e instanceof Error ? e.message : tr('Execution failed', 'Eksekusi gagal'));
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const handleRollback = async (execId: string) => {
    setErrorMsg(null);
    setBusyId(execId);
    try {
      await actions.rollbackRemediation(execId);
      await load();
    } catch (e) {
      setErrorMsg(e instanceof Error ? e.message : tr('Rollback failed', 'Rollback gagal'));
    } finally {
      setBusyId(null);
    }
  };

  if (loading || !bundle) return null;

  const mode = bundle.policy.mode;
  const isReadOnly = mode === 'read_only';

  return (
    <div className="provenance-card">
      <div className="provenance-header">
        <div className="provenance-title">
          <Terminal className="provenance-icon" aria-hidden />
          <span>{tr('Agent Remediation Playbooks (AEGIS1 / AEGIS2)', 'Playbook Perbaikan Agen (AEGIS1 / AEGIS2)')}</span>
        </div>
        <Tag>{modeLabel(mode)}</Tag>
      </div>

      <p className="prose muted" style={{ fontSize: '0.82rem', marginTop: '0.35rem' }}>
        {isReadOnly
          ? tr(
              'Mode Level 0 (Read-Only) aktif. AI hanya menyarankan perintah di bawah. Untuk membiarkan AI mengeksekusi langsung dengan izin 2 langkah, ubah mode di Pengaturan.',
              'Mode Level 0 (Read-Only) aktif. AI hanya menyarankan perintah di bawah. Untuk membiarkan AI mengeksekusi langsung dengan izin 2 langkah, ubah mode di Pengaturan.',
            )
          : mode === 'approval'
            ? tr(
                'Mode Level 1 (Minta Izin) aktif: AI telah menyiapkan perintah perbaikan yang aman. Klik tombol "Jalankan Perbaikan" untuk mengeksekusi ke server.',
                'Mode Level 1 (Minta Izin) aktif: AI telah menyiapkan perintah perbaikan yang aman. Klik tombol "Jalankan Perbaikan" untuk mengeksekusi ke server.',
              )
            : tr(
                'Mode Level 2 (Otomatis) aktif: AI diizinkan mengeksekusi perbaikan langsung secara otonom.',
                'Mode Level 2 (Otomatis) aktif: AI diizinkan mengeksekusi perbaikan langsung secara otonom.',
              )}
      </p>

      {errorMsg && (
        <div
          style={{
            marginTop: '0.6rem',
            padding: '0.55rem 0.75rem',
            borderRadius: '6px',
            border: '1px solid var(--status-critical-border)',
            background: 'var(--status-critical-bg)',
            color: 'var(--status-critical-fg)',
            fontSize: '0.8rem',
          }}
        >
          {errorMsg}
        </div>
      )}

      <div style={{ marginTop: '0.75rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        {bundle.proposals.map((pb) => {
          const accepted = Boolean(acceptedMap[pb.playbook_id]);
          return (
            <div
              key={pb.playbook_id}
              style={{
                padding: '0.75rem',
                borderRadius: '8px',
                background: 'var(--color-surface-sunken)',
                border: '1px solid var(--color-border-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.45rem',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                <strong style={{ fontSize: '0.86rem' }}>
                  [{pb.agent_slot}] {lang === 'id' ? pb.title_id : pb.title_en}
                </strong>
                <Tag>{pb.anti_lockout_safe ? tr('Anti-Lockout: Safe', 'Anti-Lockout: Aman') : tr('Anti-Lockout: Blocked', 'Anti-Lockout: Diblokir')}</Tag>
              </div>

              <div style={{ fontSize: '0.76rem', color: pb.anti_lockout_safe ? 'var(--color-text-muted)' : 'var(--status-warning-fg)' }}>
                {lang === 'id' ? pb.anti_lockout_reason_id : pb.anti_lockout_reason_en}
              </div>

              <code className="mono" style={{ fontSize: '0.74rem', padding: '0.35rem 0.5rem', borderRadius: '4px', background: 'var(--color-surface)', border: '1px solid var(--color-border-subtle)', overflowX: 'auto' }}>
                {pb.command}
              </code>

              <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
                <strong>{tr('Service Impact:', 'Dampak Layanan:')}</strong> {lang === 'id' ? pb.service_impact_id : pb.service_impact_en}
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>
                <strong>{tr('Rollback:', 'Rollback:')}</strong> <code className="mono">{pb.rollback_command}</code>
              </div>

              {!isReadOnly && (
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', marginTop: '0.4rem', paddingTop: '0.4rem', borderTop: '1px dashed var(--color-border-subtle)' }}>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={accepted}
                      onChange={(e) => setAcceptedMap((m) => ({ ...m, [pb.playbook_id]: e.target.checked }))}
                    />
                    <span>{tr('Saya menyetujui perintah ini dijalankan ke server', 'Saya menyetujui perintah ini dijalankan ke server')}</span>
                  </label>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={!accepted || busyId === pb.playbook_id}
                    onClick={() => handleExecute(pb.playbook_id)}
                  >
                    {busyId === pb.playbook_id
                      ? tr('Menjalankan…', 'Menjalankan…')
                      : tr('⚡ Jalankan Perbaikan Sekarang', '⚡ Jalankan Perbaikan Sekarang')}
                  </Button>
                </div>
              )}
            </div>
          );
        })}

        {bundle.executions.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', marginTop: '0.25rem' }}>
            <strong style={{ fontSize: '0.8rem' }}>{tr('Execution & Rollback History', 'Riwayat Eksekusi & Rollback')}</strong>
            {bundle.executions.map((ex) => (
              <div
                key={ex.id}
                style={{
                  padding: '0.55rem 0.7rem',
                  borderRadius: '6px',
                  border: '1px solid var(--color-border-subtle)',
                  background: 'var(--color-surface)',
                  fontSize: '0.77rem',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '0.5rem',
                  flexWrap: 'wrap',
                }}
              >
                <div>
                  <span className="mono" style={{ fontWeight: 600 }}>{ex.playbook_id}</span> ·{' '}
                  <Tag>{ex.status}</Tag> · <span className="muted">{ex.output}</span>
                </div>
                {ex.status === 'executed' && (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busyId === ex.id}
                    onClick={() => handleRollback(ex.id)}
                  >
                    {busyId === ex.id ? tr('Rolling back…', 'Membatalkan…') : tr('Rollback', 'Batalkan (Rollback)')}
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
