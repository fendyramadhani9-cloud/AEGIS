import { useState } from 'react';
import { Calendar, CheckCircle2, Clock, Database, HardDrive, Info, Moon, Palette, RefreshCw, Sun, Trash2 } from 'lucide-react';
import { Screen } from '../components/AppShell';
import { Group, KeyValues, Notice, PageIntro, Row, Section, Tag } from '../components/ui';
import { actions, api } from '../data/api';
import type { RemediationMode } from '../data/types';
import { useQuery } from '../lib/hooks';
import { usePrefs, type ThemePref, type TimeZonePref } from '../lib/preferences';
import { useTimeFormat } from '../lib/time';
import { useI18n } from '../lib/i18n';

export function SettingsScreen() {
  const { prefs, resolvedTheme, update } = usePrefs();
  const { dateTime } = useTimeFormat();
  const { tr } = useI18n();

  const [retentionPolicy, setRetentionPolicy] = useState<'7d' | '30d' | '90d' | '365d' | 'custom'>('30d');
  const [targetScope, setTargetScope] = useState<'all' | 'resolved_only' | 'incidents' | 'findings'>('all');
  const [customDate, setCustomDate] = useState<string>('');
  const [isPurging, setIsPurging] = useState<boolean>(false);
  const [purgeResult, setPurgeResult] = useState<any>(null);
  const [purgeError, setPurgeError] = useState<string | null>(null);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [policyMsg, setPolicyMsg] = useState<string | null>(null);

  const q = useQuery(async () => {
    const [sys, aiRoles, storage, remediationPolicy] = await Promise.all([
      api.system(),
      api.aiRoles(),
      api.storageStats().catch(() => null),
      api.remediationPolicy().catch(() => null),
    ]);
    return { sys, aiRoles, storage, remediationPolicy };
  });

  return (
    <Screen title={tr('Settings', 'Pengaturan')} back="/">
      <PageIntro>
        {tr(
          'Configure display preferences and inspect system component health. Security controls are not configured here as the AEGIS agent is strictly read-only.',
          'Konfigurasikan preferensi tampilan dan periksa kesehatan komponen sistem. Kontrol keamanan tidak diubah di sini karena agen AEGIS bersifat read-only.',
        )}
      </PageIntro>

      <div className="desktop-grid-2">
        {/* Left Column: Display Preferences */}
        <div className="desktop-grid-2__main">
          {/* --- Theme & Visuals --- */}
          <Section title={tr('Appearance', 'Tampilan')}>
            <Group>
              <div className="setting-tile">
                <div className="setting-tile__label">
                  <Palette className="muted-icon" aria-hidden />
                  <div>
                    <strong>Theme mode</strong>
                    <p className="setting-tile__desc">
                      Current: {resolvedTheme === 'light' ? 'Warm Ivory & Forest Green' : 'Deep Charcoal & Liquid Amber'}
                    </p>
                  </div>
                </div>
                <div className="theme-toggle-group" role="radiogroup" aria-label="Theme selection">
                  {[
                    { id: 'system', label: 'Auto' },
                    { id: 'light', label: 'Light' },
                    { id: 'dark', label: 'Dark' },
                  ].map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      className={`theme-toggle-btn ${prefs.theme === opt.id ? 'is-active' : ''}`}
                      onClick={() => update({ theme: opt.id as ThemePref })}
                      role="radio"
                      aria-checked={prefs.theme === opt.id}
                    >
                      {opt.id === 'light' ? <Sun aria-hidden /> : opt.id === 'dark' ? <Moon aria-hidden /> : null}
                      <span>{opt.label}</span>
                    </button>
                  ))}
                </div>
              </div>
            </Group>
          </Section>

          {/* --- Agent Execution Authority Mode --- */}
          <Section
            title={tr('AI Remediation Execution Mode', 'Mode Eksekusi Perbaikan AI')}
            description={tr(
              'Configure how much autonomy AI agents have when repairing detected vulnerabilities and security incidents.',
              'Pilih seberapa besar wewenang agen AI dalam memperbaiki celah keamanan dan insiden yang terdeteksi di server.',
            )}
          >
            <Group>
              <div style={{ padding: '16px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
                {[
                  {
                    id: 'read_only' as RemediationMode,
                    levelBadge: tr('Level 0 · Safe Default', 'Level 0 · Aman Default'),
                    title: tr('Read-Only (Recommendations Only)', 'Read-Only (Hanya Rekomendasi)'),
                    desc: tr(
                      'AI only analyzes, provides explanation, and shows bash commands. Zero automated changes to your server. You run commands manually.',
                      'AI hanya memantau dan memberikan panduan perbaikan (script/command). AI tidak akan pernah mengubah file atau mengeksekusi apapun di server. Lo yang ketik dan eksekusi sendiri.',
                    ),
                    tone: 'healthy',
                    requireConfirm: false,
                  },
                  {
                    id: 'approval' as RemediationMode,
                    levelBadge: tr('Level 1 · Recommended (2-Step)', 'Level 1 · Rekomendasi (2 Langkah)'),
                    title: tr('Ask Before Running (Approval Required)', 'Minta Izin Dulu (2 Langkah: Izin Manual)'),
                    desc: tr(
                      'Like Antigravity: AI prepares safe, allowlisted repair commands and asks for confirmation. AI only executes when you click "Approve & Run".',
                      'Mirip Antigravity: AI otomatis merancang perintah perbaikan yang aman dan menampilkannya di layar. Agen HANYA mengeksekusi ke server setelah lo klik tombol "Izinkan & Jalankan".',
                    ),
                    tone: 'warning',
                    requireConfirm: false,
                  },
                  {
                    id: 'auto_risk_accepted' as RemediationMode,
                    levelBadge: tr('Level 2 · High Autonomy', 'Level 2 · Otomatis Penuh'),
                    title: tr('Autonomous (Direct Execution Without Asking)', 'Otonom / Langsung Gas (Tanpa Nanya)'),
                    desc: tr(
                      'Like Antigravity bypass: AI immediately executes allowlisted playbooks the moment a vulnerability is detected, without waiting for manual approval.',
                      'Mirip Antigravity mode bypass: AI langsung otomatis mengeksekusi perbaikan ke server seketika celah terdeteksi tanpa perlu menunggu konfirmasi lo.',
                    ),
                    tone: 'critical',
                    requireConfirm: true,
                  },
                ].map((modeOpt) => {
                  const currentMode = q.data?.remediationPolicy?.mode ?? 'read_only';
                  const isSelected = currentMode === modeOpt.id;

                  return (
                    <div
                      key={modeOpt.id}
                      onClick={async () => {
                        if (policyBusy || isSelected) return;

                        if (modeOpt.requireConfirm) {
                          const agree = window.confirm(
                            tr(
                              'WARNING: Level 2 enables automatic fixes on your host without asking for your approval. Are you sure you want to enable Autonomous Mode?',
                              'PERINGATAN: Level 2 akan mengizinkan AI langsung memperbaiki server secara otomatis tanpa minta izin lo tiap kali ada celah. Yakin mau aktifkan mode Otomatis?',
                            ),
                          );
                          if (!agree) return;
                        }

                        setPolicyBusy(true);
                        setPolicyMsg(null);
                        try {
                          await actions.updateRemediationPolicy(
                            modeOpt.id,
                            modeOpt.id !== 'read_only',
                          );
                          setPolicyMsg(
                            tr(
                              `Remediation mode updated to ${modeOpt.title}`,
                              `Mode perbaikan berhasil diubah ke ${modeOpt.title}`,
                            ),
                          );
                          q.retry();
                        } catch (e) {
                          setPolicyMsg(e instanceof Error ? e.message : 'Error updating mode');
                        } finally {
                          setPolicyBusy(false);
                        }
                      }}
                      style={{
                        padding: '14px 16px',
                        borderRadius: '8px',
                        border: isSelected
                          ? '2px solid var(--color-brand, #2563eb)'
                          : '1px solid var(--border, #333)',
                        background: isSelected
                          ? 'var(--surface-3, rgba(37, 99, 235, 0.08))'
                          : 'var(--surface-2, rgba(255, 255, 255, 0.02))',
                        cursor: isSelected ? 'default' : 'pointer',
                        transition: 'all 0.15s ease',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '6px',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                          <input
                            type="radio"
                            name="remediation_mode_radio"
                            checked={isSelected}
                            readOnly
                            style={{ cursor: 'pointer', transform: 'scale(1.15)' }}
                          />
                          <strong style={{ fontSize: '0.92rem', color: isSelected ? 'var(--color-brand)' : 'var(--text)' }}>
                            {modeOpt.title}
                          </strong>
                        </div>
                        <Tag>
                          {isSelected ? tr('● Active Mode', '● Sedang Aktif') : modeOpt.levelBadge}
                        </Tag>
                      </div>

                      <p style={{ margin: '2px 0 0 28px', fontSize: '0.82rem', lineHeight: '1.45', color: 'var(--text-muted, #888)' }}>
                        {modeOpt.desc}
                      </p>
                    </div>
                  );
                })}

                {policyMsg && (
                  <div style={{ padding: '8px 12px', background: 'rgba(37, 99, 235, 0.1)', color: 'var(--color-brand)', borderRadius: '6px', fontSize: '0.82rem' }}>
                    {policyMsg}
                  </div>
                )}
              </div>
            </Group>
          </Section>

          {/* --- Time & Formats --- */}
          <Section title="Date & Time Formatting">
            <Group>
              <div className="setting-tile">
                <div className="setting-tile__label">
                  <Clock className="muted-icon" aria-hidden />
                  <div>
                    <strong>Time zone</strong>
                    <p className="setting-tile__desc">Display timestamps in local browser time or strict UTC</p>
                  </div>
                </div>
                <div className="theme-toggle-group" role="radiogroup" aria-label="Time zone selection">
                  {[
                    { id: 'local', label: 'Local' },
                    { id: 'utc', label: 'UTC' },
                  ].map((tz) => (
                    <button
                      key={tz.id}
                      type="button"
                      className={`theme-toggle-btn ${prefs.timeZone === tz.id ? 'is-active' : ''}`}
                      onClick={() => update({ timeZone: tz.id as TimeZonePref })}
                      role="radio"
                      aria-checked={prefs.timeZone === tz.id}
                    >
                      <span>{tz.label}</span>
                    </button>
                  ))}
                </div>
              </div>

              <Row
                title="Relative time display"
                subtitle="Show '12 min ago' on cards, with exact dates on detail views"
                trailing={
                  <label className="switch">
                    <input
                      type="checkbox"
                      checked={prefs.relativeTimes}
                      onChange={(e) => update({ relativeTimes: e.target.checked })}
                    />
                    <span className="switch__slider" />
                  </label>
                }
              />
            </Group>
          </Section>

          {/* --- S3-style Data Retention & Storage Lifecycle --- */}
          <Section
            title="Data Retention & Lifecycle (S3-Style)"
            description="Manage SQLite database size, purge historical security incidents and findings, and reclaim disk space with VACUUM."
          >
            <Group>
              {q.data?.storage && (
                <div style={{ padding: '0.75rem 1rem', background: 'var(--surface-2)', borderRadius: '6px', border: '1px solid var(--border)', marginBottom: '0.75rem' }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '0.75rem', fontSize: '0.85rem' }}>
                    <div>
                      <div className="muted" style={{ fontSize: '0.75rem' }}>Database File Size</div>
                      <strong className="mono">{(q.data.storage.databaseSizeBytes / 1024).toFixed(1)} KB</strong>
                    </div>
                    <div>
                      <div className="muted" style={{ fontSize: '0.75rem' }}>Total Incidents</div>
                      <strong className="mono">{q.data.storage.totalIncidents} ({q.data.storage.resolvedIncidents} resolved)</strong>
                    </div>
                    <div>
                      <div className="muted" style={{ fontSize: '0.75rem' }}>Security Findings</div>
                      <strong className="mono">{q.data.storage.totalSecurityFindings} ({q.data.storage.resolvedSecurityFindings} resolved)</strong>
                    </div>
                    <div>
                      <div className="muted" style={{ fontSize: '0.75rem' }}>Security Runs</div>
                      <strong className="mono">{q.data.storage.totalSecurityRuns}</strong>
                    </div>
                  </div>
                </div>
              )}

              {/* Retention Policy Selection */}
              <div className="setting-tile">
                <div className="setting-tile__label">
                  <HardDrive className="muted-icon" aria-hidden />
                  <div>
                    <strong>Retention Policy</strong>
                    <p className="setting-tile__desc">Masa simpan histori celah & insiden sebelum dibersihkan</p>
                  </div>
                </div>
                <div className="theme-toggle-group" role="radiogroup" aria-label="Retention Policy">
                  {[
                    { id: '7d', label: '7 Hari' },
                    { id: '30d', label: '30 Hari' },
                    { id: '90d', label: '90 Hari' },
                    { id: '365d', label: '1 Tahun' },
                    { id: 'custom', label: 'Pilih Tanggal' },
                  ].map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className={`theme-toggle-btn ${retentionPolicy === p.id ? 'is-active' : ''}`}
                      onClick={() => setRetentionPolicy(p.id as any)}
                    >
                      <span>{p.label}</span>
                    </button>
                  ))}
                </div>
              </div>

              {retentionPolicy === 'custom' && (
                <div style={{ padding: '0.75rem 1rem', display: 'flex', alignItems: 'center', gap: '0.75rem', background: 'var(--surface-2)', borderRadius: '6px' }}>
                  <Calendar size={18} className="muted" />
                  <span style={{ fontSize: '0.85rem', fontWeight: 500 }}>Hapus data sebelum tanggal:</span>
                  <input
                    type="date"
                    className="input"
                    value={customDate}
                    onChange={(e) => setCustomDate(e.target.value)}
                    style={{ fontSize: '0.85rem', padding: '0.35rem 0.5rem' }}
                  />
                </div>
              )}

              {/* Target Scope */}
              <div className="setting-tile">
                <div className="setting-tile__label">
                  <Database className="muted-icon" aria-hidden />
                  <div>
                    <strong>Target Scope Pembersihan</strong>
                    <p className="setting-tile__desc">Tentukan cakupan data yang akan dihapus</p>
                  </div>
                </div>
                <div className="theme-toggle-group" role="radiogroup" aria-label="Target Scope">
                  {[
                    { id: 'all', label: 'Semua Data' },
                    { id: 'resolved_only', label: 'Hanya yg Sudah Selesai' },
                    { id: 'findings', label: 'Hanya Celah/Findings' },
                    { id: 'incidents', label: 'Hanya Insiden' },
                  ].map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      className={`theme-toggle-btn ${targetScope === s.id ? 'is-active' : ''}`}
                      onClick={() => setTargetScope(s.id as any)}
                    >
                      <span>{s.label}</span>
                    </button>
                  ))}
                </div>
              </div>

              {/* Action Buttons & Feedback */}
              <div style={{ padding: '0.75rem 1rem', display: 'flex', flexWrap: 'wrap', gap: '0.5rem', alignItems: 'center' }}>
                <button
                  type="button"
                  className="btn btn--secondary"
                  disabled={isPurging || (retentionPolicy === 'custom' && !customDate)}
                  onClick={async () => {
                    setIsPurging(true);
                    setPurgeError(null);
                    try {
                      const res = await api.purgeRetention({
                        policy: retentionPolicy,
                        customCutoffDate: retentionPolicy === 'custom' && customDate ? new Date(customDate).toISOString() : undefined,
                        targetScope,
                        dryRun: true,
                      });
                      setPurgeResult(res);
                    } catch (e: any) {
                      setPurgeError(e?.message || 'Gagal mengecek simulasi purge');
                    } finally {
                      setIsPurging(false);
                    }
                  }}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}
                >
                  <RefreshCw size={14} className={isPurging ? 'spin' : ''} /> Simulasi Cek (Dry Run)
                </button>

                <button
                  type="button"
                  className="btn btn--primary"
                  disabled={isPurging || (retentionPolicy === 'custom' && !customDate)}
                  onClick={async () => {
                    const confirmMsg = `Yakin ingin menghapus data histori dengan retensi ${retentionPolicy} (scope: ${targetScope})? Database akan otomatis di-VACUUM setelah pembersihan.`;
                    if (!window.confirm(confirmMsg)) return;

                    setIsPurging(true);
                    setPurgeError(null);
                    try {
                      const res = await api.purgeRetention({
                        policy: retentionPolicy,
                        customCutoffDate: retentionPolicy === 'custom' && customDate ? new Date(customDate).toISOString() : undefined,
                        targetScope,
                        dryRun: false,
                      });
                      setPurgeResult(res);
                      q.retry();
                    } catch (e: any) {
                      setPurgeError(e?.message || 'Gagal menjalankan pembersihan data');
                    } finally {
                      setIsPurging(false);
                    }
                  }}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', background: 'var(--tone-critical)', borderColor: 'var(--tone-critical)' }}
                >
                  <Trash2 size={14} /> Eksekusi Pembersihan & Reclaim Disk
                </button>
              </div>

              {purgeError && (
                <div style={{ margin: '0.5rem 1rem', padding: '0.5rem 0.75rem', background: 'rgba(239, 68, 68, 0.1)', color: 'var(--tone-critical)', borderRadius: '6px', fontSize: '0.85rem' }}>
                  {purgeError}
                </div>
              )}

              {purgeResult && (
                <div style={{ margin: '0.5rem 1rem', padding: '0.75rem', background: 'var(--surface-2)', borderRadius: '6px', border: '1px solid var(--border)', fontSize: '0.85rem' }}>
                  <div style={{ fontWeight: 600, color: purgeResult.dryRun ? 'var(--text)' : 'var(--tone-healthy)', marginBottom: '0.25rem' }}>
                    {purgeResult.dryRun ? 'Hasil Simulasi (Tidak ada data terhapus):' : 'Pembersihan Berhasil! Database telah di-VACUUM:'}
                  </div>
                  <ul style={{ margin: 0, paddingLeft: '1.2rem', lineHeight: 1.6 }}>
                    <li>Insiden terhapus: <strong>{purgeResult.purgedIncidents}</strong></li>
                    <li>Temuan celah terhapus: <strong>{purgeResult.purgedFindings}</strong></li>
                    <li>Security runs terhapus: <strong>{purgeResult.purgedRuns}</strong></li>
                    <li>Ukuran DB sebelum: <strong>{(purgeResult.databaseSizeBytesBefore / 1024).toFixed(1)} KB</strong></li>
                    <li>Ukuran DB sesudah: <strong>{(purgeResult.databaseSizeBytesAfter / 1024).toFixed(1)} KB</strong></li>
                  </ul>
                </div>
              )}
            </Group>
          </Section>
        </div>

        {/* Right Column: Health & Architecture */}
        <div className="desktop-grid-2__side">
          {/* --- System Health (PRD §7.10 & §9.2) --- */}
          <Section title="Backend & Pipeline Health">
            <Group>
              {q.data?.sys ? (
                <KeyValues
                  items={[
                    [
                      'Collector API',
                      <span className="status-indicator">
                        <CheckCircle2 className="text-healthy" aria-hidden /> Running (FastAPI)
                      </span>,
                    ],
                    [
                      'Rules Engine',
                      <span className="status-indicator">
                        <CheckCircle2 className="text-healthy" aria-hidden /> Deterministic detection active
                      </span>,
                    ],
                    [
                      'AI Provider',
                      <span className="status-indicator">
                        {q.data.sys.aiProvider === 'ok' ? (
                          <span className="text-healthy">Online (4-Key Role Routing Active)</span>
                        ) : (
                          <span className="text-warning">Degraded ({q.data.sys.aiProviderNote ?? 'Intermittent'})</span>
                        )}
                      </span>,
                    ],
                    ['Evidence Bucket', 'MinIO (Private S3 storage)'],
                    ['Health checked', dateTime(q.data.sys.checkedAt)],
                  ]}
                />
              ) : (
                <div style={{ padding: '16px' }}>Checking component health…</div>
              )}
            </Group>
          </Section>

          {/* --- 4-Key AI Role Allocation Matrix --- */}
          {q.data?.aiRoles && q.data.aiRoles.length > 0 && (
            <Section
              title="4-Key AI Role Allocation & Failover"
              description="Dedicated Gemini API key routing across the 4 AEGIS AI roles (including AEGIS4 Self-Defense Guardian), with automatic cross-key failover."
            >
              <Group>
                {q.data.aiRoles.map((r: any) => (
                  <Row
                    key={r.roleId}
                    title={r.roleName}
                    subtitle={r.purpose}
                    meta={
                      <>
                        <span className="mono">Model: {r.model}</span>
                        <span aria-hidden>·</span>
                        <span className="mono">Failover: {r.failoverSlots.join(' → ')}</span>
                      </>
                    }
                    trailing={<Tag>{r.keySlot}</Tag>}
                  />
                ))}
              </Group>
            </Section>
          )}

          {/* --- Architecture & Scope Transparency --- */}
          <Section title="Product Principles & Limits">
            <Group>
              <KeyValues
                items={[
                  ['Product', 'AEGIS Linux Security Monitor'],
                  ['Version', <Tag>v1.0 MVP</Tag>],
                  ['Agent Mode', 'Read-only (No auto-remediation, no blocking)'],
                  ['Supported Host OS', 'Ubuntu Server (22.04 / 24.04 LTS)'],
                  [
                    'Monitored Sources',
                    'SSH auth (/var/log/auth.log), sudo/PAM, Linux auditd (/var/log/audit/audit.log), Nginx/Apache web logs, systemd & kernel journal',
                  ],
                ]}
              />
            </Group>
          </Section>

          <Notice tone="info" icon={Info} title="Security Notice">
            AEGIS never stores or transmits private SSH keys, user passwords, or session tokens. All AI requests use
            sanitized and redacted context only.
          </Notice>
        </div>
      </div>
    </Screen>
  );
}
