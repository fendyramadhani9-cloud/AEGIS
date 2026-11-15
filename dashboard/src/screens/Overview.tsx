import { Link } from 'react-router-dom';
import { CircleAlert, FileText, Info, ListTree, Radio, ShieldCheck } from 'lucide-react';
import { Screen } from '../components/AppShell';
import { AlertRow, EvidenceBanner, FindingRow, GapRow, PipelineHealthWidget } from '../components/domain';
import { EmptyState, QueryView, SkeletonBlock, SkeletonList } from '../components/states';
import { Badge, Group, LinkButton, Notice, Row, Section, SectionLink, Tag } from '../components/ui';
import { api, hostName } from '../data/api';
import type { AgentStatus } from '../data/types';
import { useQuery } from '../lib/hooks';
import { agentStatusMeta, evidenceStatusMeta, reportStatusMeta } from '../lib/status';
import { useTimeFormat } from '../lib/time';
import { useI18n } from '../lib/i18n';

const DAY = 24 * 3600_000;

export function OverviewScreen() {
  const { when, date } = useTimeFormat();
  const { tr } = useI18n();
  const q = useQuery(async () => {
    const [hosts, alerts, findings, gaps, evidence, reports, system, pipelineHealth, guardian, aiRoles] = await Promise.all([
      api.hosts(),
      api.alerts(),
      api.findings(),
      api.gaps({ openOnly: true }),
      api.evidence(),
      api.reports(),
      api.system(),
      api.pipelineHealth(),
      api.guardianStatus(),
      api.aiRoles(),
    ]);
    return { hosts, alerts, findings, gaps, evidence, reports, system, pipelineHealth, guardian, aiRoles };
  });

  return (
    <Screen title={tr('Overview', 'Ringkasan')}>
      <QueryView
        query={q}
        loading={
          <>
            <SkeletonBlock height={88} />
            <SkeletonList rows={3} />
            <SkeletonList rows={2} />
          </>
        }
      >
        {({ hosts, alerts, findings, gaps, evidence, reports, system, pipelineHealth, guardian, aiRoles }) => {
          if (hosts.length === 0)
            return (
              <EmptyState brand title="No hosts registered yet">
                Install the AEGIS agent on an Ubuntu Server host and configure it with this backend’s endpoint. The host
                appears here after its first report.
              </EmptyState>
            );

          const counts = hosts.reduce(
            (acc, h) => ({ ...acc, [h.agentStatus]: acc[h.agentStatus] + 1 }),
            { online: 0, delayed: 0, offline: 0, unknown: 0 } as Record<AgentStatus, number>,
          );
          const latest = hosts
            .filter((h) => h.lastDataAt)
            .sort((a, b) => b.lastDataAt!.localeCompare(a.lastDataAt!))[0];
          const recentAlerts = alerts.filter((a) => Date.now() - new Date(a.detectedAt).getTime() < DAY);
          const failed = findings.filter((f) => f.status === 'fail');
          const notChecked = findings.filter((f) => f.status === 'not_checked').length;
          const active = evidence.filter((e) => e.status === 'active');
          const latestReport = reports[0];

          const critHighAlerts = alerts.filter(
            (a) =>
              (a.severity === 'critical' || a.severity === 'high') &&
              a.investigationStatus !== 'resolved' &&
              a.investigationStatus !== 'false_positive',
          );
          const warnCount = findings.filter((f) => f.status === 'warning').length;
          const totalPass = findings.filter((f) => f.status === 'pass').length;

          const siagaLevel =
            critHighAlerts.length > 0 || counts.offline > 0
              ? {
                  code: 'SIAGA I · KRITIS',
                  color: 'var(--status-critical-fg)',
                  desc: tr(
                    `${critHighAlerts.length} active Critical/High incident(s) require immediate operator investigation.`,
                    `${critHighAlerts.length} insiden Kritis/Tinggi aktif memerlukan investigasi operator segera.`,
                  ),
                }
              : failed.length > 0 || recentAlerts.length > 0
                ? {
                    code: 'SIAGA II · WASPADA',
                    color: 'var(--status-warning-fg)',
                    desc: tr(
                      `${failed.length} non-compliant CIS/DISA-STIG posture control(s) detected across monitored nodes.`,
                      `${failed.length} kontrol postur CIS/DISA-STIG tidak patuh terdeteksi pada node terpantau.`,
                    ),
                  }
                : {
                    code: 'SIAGA III · TERKENDALI',
                    color: 'var(--status-healthy-fg)',
                    desc: tr(
                      'All monitored nodes online with zero active incidents and compliant security baseline.',
                      'Semua node terpantau online dengan nol insiden aktif dan baseline keamanan patuh.',
                    ),
                  };

          return (
            <>
              {/* --- Agent status strip --- */}
              <section className="section fleet-section" aria-label="Agent status">
                <div className="fleet">
                  {(['online', 'delayed', 'offline', 'unknown'] as AgentStatus[]).map((s) => {
                    const m = agentStatusMeta[s];
                    const Icon = m.icon;
                    return (
                      <Link
                        key={s}
                        to={`/hosts?status=${s}`}
                        className={`fleet__cell tone-${m.tone} ${counts[s] === 0 ? 'is-zero' : ''}`}
                      >
                        <span className="fleet__count">{counts[s]}</span>
                        <span className="fleet__label">
                          <Icon aria-hidden />
                          {m.label}
                        </span>
                      </Link>
                    );
                  })}
                </div>
                <p className="fleet__foot">
                  {latest ? (
                    <>
                      {tr('Last data received', 'Data terakhir diterima')} <strong>{when(latest.lastDataAt)}</strong> {tr('from', 'dari')}{' '}
                      <span className="mono">{latest.hostname}</span> · {hosts.length} host
                    </>
                  ) : (
                    tr('No data received from any host yet', 'Belum ada data yang diterima dari host mana pun')
                  )}
                </p>
              </section>

              {/* --- Defense Cyber Readiness / Tingkat Siaga Siber Card --- */}
              <section className="section" aria-label={tr('Defense Cyber Readiness Posture', 'Postur Kesiapan Pertahanan Siber')}>
                <div className="provenance-card">
                  <div className="provenance-header">
                    <div className="provenance-title">
                      <ShieldCheck className="provenance-icon" aria-hidden />
                      <span>{tr('Cyber Readiness Status', 'Status Kesiapan Siber')}</span>
                    </div>
                    <Tag>
                      <strong style={{ color: siagaLevel.color }}>{siagaLevel.code}</strong>
                    </Tag>
                  </div>
                  <p className="ai-panel__note" style={{ marginTop: '0.4rem', marginBottom: '0.75rem' }}>
                    {siagaLevel.desc}
                  </p>
                  <div className="provenance-grid">
                    <div className="provenance-item">
                      <span className="provenance-label">{tr('Posture Compliance', 'Kepatuhan Postur')}</span>
                      <span className="provenance-value mono">
                        {totalPass}/{findings.length} {tr('Passing', 'Lulus')} (
                        {Math.round((totalPass / Math.max(1, findings.length)) * 100)}%)
                      </span>
                    </div>
                    <div className="provenance-item">
                      <span className="provenance-label">{tr('Findings Summary', 'Ringkasan Temuan')}</span>
                      <span className="provenance-value mono">
                        {failed.length} {tr('Failed', 'Gagal')} · {warnCount} {tr('Warn', 'Peringatan')}
                      </span>
                    </div>
                    <div className="provenance-item">
                      <span className="provenance-label">{tr('Active Alerts (24h)', 'Peringatan Aktif (24j)')}</span>
                      <span className="provenance-value mono">
                        {recentAlerts.length} {tr('Alert(s)', 'Peringatan')}
                      </span>
                    </div>
                    <div className="provenance-item">
                      <span className="provenance-label">{tr('AI Orchestration', 'Orkestrasi AI')}</span>
                      <span className="provenance-value mono" style={{ whiteSpace: 'nowrap' }}>
                        {(() => {
                          const configured = (aiRoles ?? []).filter((r) => r.configured);
                          return configured.length > 0
                            ? `${configured.length}-${tr('Key Active', 'Kunci Aktif')} (${configured[0].keySlot}–${configured[configured.length - 1].keySlot})`
                            : tr('Deterministic (0 Keys)', 'Deterministik (0 Kunci)');
                        })()}
                      </span>
                    </div>
                    {(() => {
                      const telHost = hosts.find((h) => h.agentStatus === 'online' && h.metrics) ?? hosts.find((h) => h.metrics);
                      if (!telHost?.metrics) return null;
                      return (
                        <div className="provenance-item">
                          <span className="provenance-label">{tr('Host Telemetry', 'Telemetri Host')} ({telHost.hostname})</span>
                          <span className="provenance-value mono">
                            CPU {telHost.metrics.cpuPercent.toFixed(1)}% · RAM {telHost.metrics.ramPercent.toFixed(1)}% ({(telHost.metrics.ramUsedMb / 1024).toFixed(1)} GB) · Disk {telHost.metrics.diskPercent.toFixed(0)}% · ↓{telHost.metrics.netRxMbps.toFixed(2)}/↑{telHost.metrics.netTxMbps.toFixed(2)} Mbps
                          </span>
                        </div>
                      );
                    })()}
                  </div>
                </div>
              </section>

              {active.map((s) => (
                <EvidenceBanner key={s.id} session={s} />
              ))}

              {system && system.aiProvider !== 'ok' && (
                <Notice tone="info" icon={Info} title="AI explanations may be delayed">
                  {system.aiProviderNote ?? 'The AI provider is not responding normally.'} Rules and monitoring keep
                  running without AI.
                </Notice>
              )}

              {/* Responsive 2-column layout for Desktop / Tablet */}
              <div className="desktop-grid-2">
                <div className="desktop-grid-2__main">
                  {/* --- Alerts --- */}
                  <Section
                    title={tr(`RM alerts · last 24 h (${recentAlerts.length})`, `Peringatan RM · 24 jam terakhir (${recentAlerts.length})`)}
                    action={<SectionLink to="/detections">{tr('All detections', 'Semua deteksi')}</SectionLink>}
                  >
                    {recentAlerts.length ? (
                      <Group>
                        {recentAlerts.slice(0, 4).map((a) => (
                          <AlertRow key={a.id} alert={a} />
                        ))}
                      </Group>
                    ) : (
                      <Group>
                        <Row
                          leading={<ShieldCheck className="muted-icon" aria-hidden />}
                          title={tr('No alerts in the last 24 hours', 'Tidak ada peringatan dalam 24 jam terakhir')}
                          subtitle={tr(
                            'Only patterns covered by active rules, on collected sources, can raise alerts.',
                            'Hanya pola yang tercakup aturan aktif pada sumber terkumpul yang dapat memicu peringatan.',
                          )}
                        />
                      </Group>
                    )}
                  </Section>

                  {/* --- SC findings --- */}
                  <Section
                    title={tr(`Failed SC checks (${failed.length})`, `Pemeriksaan SC gagal (${failed.length})`)}
                    action={<SectionLink to="/detections?tab=checks">{tr('All checks', 'Semua pemeriksaan')}</SectionLink>}
                  >
                    {failed.length ? (
                      <Group>
                        {failed.slice(0, 4).map((f) => (
                          <FindingRow key={f.id} finding={f} />
                        ))}
                      </Group>
                    ) : (
                      <Group>
                        <Row
                          title={tr('No failed checks', 'Tidak ada pemeriksaan gagal')}
                          subtitle={tr('Based on the last completed Security Checker runs.', 'Berdasarkan eksekusi Security Checker terakhir.')}
                        />
                      </Group>
                    )}
                    {notChecked > 0 && (
                      <p className="section__note">
                        <CircleAlert aria-hidden />{' '}
                        {tr(
                          `${notChecked} check${notChecked > 1 ? 's' : ''} could not run — result unknown.`,
                          `${notChecked} pemeriksaan tidak dapat dijalankan — hasil tidak diketahui.`,
                        )}
                      </p>
                    )}
                  </Section>
                </div>

                <div className="desktop-grid-2__side">
                  {/* --- Pipeline Health --- */}
                  <Section title={tr('Pipeline Health & Telemetry Streams', 'Kesehatan Pipeline & Aliran Telemetri')}>
                    <PipelineHealthWidget health={pipelineHealth} />
                  </Section>

                  {/* --- Data coverage --- */}
                  <Section title={tr(`Data coverage · open gaps (${gaps.length})`, `Cakupan data · celah terbuka (${gaps.length})`)}>
                    {gaps.length ? (
                      <Group>
                        {gaps.map((g) => (
                          <GapRow key={g.id} gap={g} />
                        ))}
                      </Group>
                    ) : (
                      <Group>
                        <Row
                          title={tr('No open telemetry gaps', 'Tidak ada celah telemetri terbuka')}
                          subtitle={tr('All configured sources are being read.', 'Semua sumber terkonfigurasi sedang dibaca.')}
                        />
                      </Group>
                    )}
                  </Section>

                  {/* --- Investigate / report entry points --- */}
                  <Section title={tr('Investigate & Reports', 'Investigasi & Laporan')}>
                    <div className="split-actions">
                      <LinkButton to="/timeline" icon={ListTree} block>
                        {tr('Timeline', 'Linimasa')}
                      </LinkButton>
                      <LinkButton to="/reports" icon={FileText} block>
                        {tr('Reports', 'Laporan')}
                      </LinkButton>
                    </div>
                    <Group>
                      <Row
                        to="/evidence"
                        leading={<Radio className={active.length ? 'brand-icon' : 'muted-icon'} aria-hidden />}
                        title={tr('Emergency Evidence Mode', 'Mode Bukti Darurat')}
                        subtitle={
                          active.length ? (
                            <Badge meta={evidenceStatusMeta.active} size="sm" variant="plain" />
                          ) : (
                            <span>{tr('Not active', 'Tidak aktif')}</span>
                          )
                        }
                        meta={
                          active.length
                            ? `${tr('On', 'Pada')} ${active.map((s) => hostName(s.hostId)).join(', ')}`
                            : tr('Time-limited extra collection for an investigation', 'Pengumpulan ekstra berbatas waktu untuk investigasi')
                        }
                      />
                      {latestReport && (
                        <Row
                          to={`/reports/${latestReport.id}`}
                          title={latestReport.title}
                          subtitle={
                            <Badge
                              meta={reportStatusMeta[latestReport.status]}
                              size="sm"
                              variant="plain"
                              spin={latestReport.status === 'pending'}
                            />
                          }
                          meta={
                            latestReport.type === 'daily'
                              ? `${tr('Period', 'Periode')} ${date(latestReport.periodStart)}`
                              : `Host: ${latestReport.hostIds.map(hostName).join(', ')}`
                          }
                        />
                      )}
                    </Group>
                  </Section>

                  {guardian && (
                    <Section
                      title={tr('Self-Defense & AI Guardrail (AEGIS4)', 'Pertahanan Mandiri & Guardrail AI (AEGIS4)')}
                      action={<Tag>{guardian.integrity?.status === 'verified' ? tr('Integrity Verified', 'Integritas Terverifikasi') : tr('Check Alert', 'Periksa Peringatan')}</Tag>}
                    >
                      <Group>
                        <Row
                          leading={<ShieldCheck className="text-healthy" aria-hidden />}
                          title={tr('User-Space Sandboxed · Zero Kernel Hooks', 'Sandbox User-Space · Nol Hook Kernel')}
                          subtitle={tr(
                            `RW confined to internal quarantine · ${guardian.stats.injections_blocked} prompt injections blocked · ${guardian.stats.outputs_guarded} outputs guarded`,
                            `RW terbatas pada karantina internal · ${guardian.stats.injections_blocked} injeksi prompt diblokir · ${guardian.stats.outputs_guarded} output dijaga`,
                          )}
                          meta={tr(
                            `Scanned: ${guardian.stats.total_scanned} · Mode: Event-Triggered (0-Token Idle)`,
                            `Dipindai: ${guardian.stats.total_scanned} · Mode: Berbasis Event (0-Token Idle)`,
                          )}
                        />
                      </Group>
                    </Section>
                  )}

                  <p className="honesty">
                    <Info aria-hidden />
                    <span>
                      {tr(
                        'No alert does not mean a host is secure. AEGIS reports what its checks and rules can observe on collected sources. It does not block traffic or change hosts.',
                        'Tidak adanya peringatan bukan berarti host aman. AEGIS melaporkan apa yang dapat diamati oleh pemeriksaan dan aturannya pada sumber yang terkumpul, tanpa memblokir lalu lintas atau mengubah host.',
                      )}
                    </span>
                  </p>
                </div>
              </div>
            </>
          );
        }}
      </QueryView>
    </Screen>
  );
}
