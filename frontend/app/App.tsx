import { FormEvent, useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Clock,
  LayoutDashboard,
  LogOut,
  Network,
  Search,
  Server,
  Settings as SettingsIcon,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../lib/api';
import type { DomainTimeline, IpIntelItem, ScanRecord, User } from '../types';
import { CyberShieldHero } from '../components/CyberShieldHero';
import { ExplainablePanel } from '../components/ExplainablePanel';
import { PdfReportButton } from '../components/PdfReportButton';
import { ReferenceLibraryView } from '../components/ReferenceLibraryView';
import { RelationshipGraph } from '../components/RelationshipGraph';
import { RiskBadge } from '../components/RiskBadge';
import { SimilarExamplesPanel } from '../components/SimilarExamplesPanel';
import { ThreatTimelineView } from '../components/ThreatTimelineView';

type PageId =
  | 'dashboard'
  | 'scanner'
  | 'relationships'
  | 'ip-intel'
  | 'timeline'
  | 'reference'
  | 'settings';

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authError, setAuthError] = useState('');
  const [providers, setProviders] = useState<{
    google: boolean;
    github: boolean;
    callbackUrls: { google: string; github: string };
  } | null>(null);

  const [page, setPage] = useState<PageId>('dashboard');
  const [dashboard, setDashboard] = useState<any>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [ips, setIps] = useState<IpIntelItem[]>([]);
  const [timelines, setTimelines] = useState<DomainTimeline[]>([]);
  const [selectedTimelineDomain, setSelectedTimelineDomain] = useState('');
  const [selectedGraphScanId, setSelectedGraphScanId] = useState('');

  const [scanInput, setScanInput] = useState('');
  const [checkRedirects, setCheckRedirects] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState('');
  const [dataError, setDataError] = useState('');
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);

  const [settings, setSettings] = useState<any>(null);
  const [settingsForm, setSettingsForm] = useState<Record<string, string>>({});
  const [settingsMsg, setSettingsMsg] = useState('');

  const loadAllUserData = useCallback(async () => {
    setDataError('');
    try {
      const [dashRes, scansRes, ipRes, timeRes, setRes] = await Promise.all([
        api.dashboard(),
        api.listScans(),
        api.getIpIntel(),
        api.getTimelines(),
        api.getSettings(),
      ]);
      setDashboard(dashRes);
      setScans(scansRes.scans || []);
      setIps(ipRes.ips || []);
      setTimelines(timeRes.timelines || []);
      if (timeRes.timelines?.length && !selectedTimelineDomain) {
        setSelectedTimelineDomain(timeRes.timelines[0].domain);
      }
      if (scansRes.scans?.length && !selectedGraphScanId) {
        setSelectedGraphScanId(scansRes.scans[0].id);
      }
      setSettings(setRes.settings || {});
      setSettingsForm({
        dns_timeout_ms: setRes.settings?.dns_timeout_ms || '4000',
        api_timeout_ms: setRes.settings?.api_timeout_ms || '5000',
      });
    } catch (err: any) {
      setDataError(err?.message || 'Failed to load data from server.');
    }
  }, [selectedGraphScanId, selectedTimelineDomain]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const oauthErr = params.get('auth_error');
    if (oauthErr) {
      const messages: Record<string, string> = {
        google_not_configured: 'Google Sign-In is not configured yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in backend/.env and restart the backend.',
        github_not_configured: 'GitHub Sign-In is not configured yet. Add GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in backend/.env and restart the backend.',
        google_cancelled: 'Google sign-in was cancelled.',
        github_cancelled: 'GitHub sign-in was cancelled.',
        invalid_state: 'Security state mismatch during OAuth sign-in. Please try again.',
        missing_code: 'Authorization code was missing from the provider callback.',
      };
      setAuthError(messages[oauthErr] || `Sign-in failed (${oauthErr}). Please try again.`);
      window.history.replaceState({}, '', window.location.pathname);
    }

    Promise.allSettled([api.me(), api.authProviders()])
      .then(([meRes, provRes]) => {
        if (meRes.status === 'fulfilled') setUser(meRes.value.user);
        else setUser(null);
        if (provRes.status === 'fulfilled') setProviders(provRes.value);
      })
      .finally(() => setAuthChecked(true));
  }, []);

  useEffect(() => {
    if (!user) return;
    loadAllUserData();

    const es = new EventSource('/api/events', { withCredentials: true });
    es.addEventListener('scan_completed', () => {
      loadAllUserData();
    });
    return () => {
      es.close();
    };
  }, [user, loadAllUserData]);

  const handleLogout = async () => {
    await api.logout().catch(() => {});
    setUser(null);
    setDashboard(null);
    setScans([]);
    setActiveScan(null);
  };

  const handleScanSubmit = async (e: FormEvent, redirectToScanner = true) => {
    e.preventDefault();
    if (scanning || !scanInput.trim()) return;
    setScanError('');
    setScanning(true);
    try {
      const result = await api.scanUrl(scanInput.trim(), checkRedirects);
      setActiveScan(result);
      setSelectedGraphScanId(result.id);
      setSelectedTimelineDomain(result.submittedDomain);
      if (redirectToScanner) setPage('scanner');
      await loadAllUserData();
    } catch (err: any) {
      setScanError(err.message || 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setSettingsMsg('');
    try {
      const res = await api.saveSettings(settingsForm);
      setSettings(res.settings);
      setSettingsMsg('Settings saved.');
    } catch (err: any) {
      setSettingsMsg(err.message || 'Failed to save settings.');
    }
  };

  if (!authChecked) {
    return (
      <div className="page-content" style={{ maxWidth: 480, marginTop: 80 }}>
        <div className="card">Initializing PhishGuard security session...</div>
      </div>
    );
  }

  if (!user) {
    const anyMissing = providers && (!providers.google || !providers.github);
    return (
      <div className="page-content" style={{ maxWidth: 760, marginTop: 32, position: 'relative', zIndex: 2 }}>
        <CyberShieldHero
          title="PhishGuard Threat Intelligence"
          subtitle="Sign in with your Google or GitHub account to access an isolated analyst workspace for URL scanning, DNS/IP relationships, and threat timelines."
        />
        <div className="card" style={{ maxWidth: 460, width: '100%', margin: '0 auto' }}>
          <div className="card-header">
            <h2 className="card-title">
              <Shield size={16} color="var(--color-high)" />
              Sign In to PhishGuard
            </h2>
          </div>
          {authError && (
            <div className="alert-banner error" style={{ marginBottom: 14 }}>
              {authError}
            </div>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <a
              href={`${import.meta.env.VITE_API_URL || ""}/api/auth/google`}
              className="btn"
              style={{
                width: '100%',
                textDecoration: 'none',
                justifyContent: 'center',
                gap: 10,
                padding: '12px 16px',
                fontWeight: 600,
              }}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
                <path fill="currentColor" d="M21.35 11.1h-9.18v2.73h5.51c-.24 1.27-.96 2.34-2.04 3.06v2.54h3.3c1.93-1.78 3.04-4.4 3.04-7.5 0-.62-.06-1.22-.17-1.83z" />
                <path fill="currentColor" d="M12.17 22c2.75 0 5.06-.91 6.75-2.47l-3.3-2.54c-.91.61-2.08.97-3.45.97-2.65 0-4.9-1.79-5.7-4.2H3.06v2.62C4.74 19.72 8.19 22 12.17 22z" />
                <path fill="currentColor" d="M6.47 13.76a5.9 5.9 0 0 1 0-3.52V7.62H3.06a9.99 9.99 0 0 0 0 8.76l3.41-2.62z" />
                <path fill="currentColor" d="M12.17 6.04c1.5 0 2.84.51 3.9 1.52l2.92-2.92C17.22 2.99 14.92 2 12.17 2 8.19 2 4.74 4.28 3.06 7.62l3.41 2.62c.8-2.41 3.05-4.2 5.7-4.2z" />
              </svg>
              <span>Continue with Google</span>
            </a>

            <a
             href={`${import.meta.env.VITE_API_URL || ""}/api/auth/github`}
              className="btn"
              style={{
                width: '100%',
                textDecoration: 'none',
                justifyContent: 'center',
                gap: 10,
                padding: '12px 16px',
                fontWeight: 600,
              }}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2z" />
              </svg>
              <span>Continue with GitHub</span>
            </a>
          </div>

          {anyMissing && (
            <div className="alert-banner" style={{ marginTop: 14, flexDirection: 'column', gap: 6, fontSize: 12 }}>
              <strong>OAuth setup required in <span className="mono">backend/.env</span>:</strong>
              {!providers.google && (
                <div>
                  Google: <span className="mono">GOOGLE_CLIENT_ID</span>, <span className="mono">GOOGLE_CLIENT_SECRET</span>
                  <br />
                  Callback URL: <span className="mono">{providers.callbackUrls.google}</span>
                </div>
              )}
              {!providers.github && (
                <div>
                  GitHub: <span className="mono">GITHUB_CLIENT_ID</span>, <span className="mono">GITHUB_CLIENT_SECRET</span>
                  <br />
                  Callback URL: <span className="mono">{providers.callbackUrls.github}</span>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    );
  }

  const navItems: { id: PageId; label: string; icon: any }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'scanner', label: 'URL Scanner', icon: Search },
    { id: 'relationships', label: 'Relationship Explorer', icon: Network },
    { id: 'ip-intel', label: 'IP Intelligence', icon: Server },
    { id: 'timeline', label: 'Threat Timeline', icon: Clock },
    { id: 'reference', label: 'Reference Library', icon: BookOpen },
    { id: 'settings', label: 'Settings', icon: SettingsIcon },
  ];

  const selectedGraphScan = scans.find((s) => s.id === selectedGraphScanId) || scans[0] || null;
  const selectedTimeline = timelines.find((t) => t.domain === selectedTimelineDomain) || timelines[0] || null;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div>
          <div className="brand-header">
            <div className="brand-emblem">
              <ShieldAlert size={18} />
            </div>
            <div>
              <div className="brand-title">PHISHGUARD</div>
              <div className="brand-subtitle">Threat Intelligence v2.0</div>
            </div>
          </div>
          <nav className="nav-list" aria-label="Main navigation">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-item ${page === item.id ? 'active' : ''}`}
                  onClick={() => setPage(item.id)}
                >
                  <Icon size={16} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>
        <div className="sidebar-footer">
          <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Signed in as <strong style={{ color: 'var(--text-primary)' }}>{user.name}</strong>
          </div>
          <button type="button" className="btn btn-sm" onClick={handleLogout}>
            <LogOut size={14} /> Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">{navItems.find((n) => n.id === page)?.label}</div>
          <div className="topbar-actions">
            <span className="badge">{user.email}</span>
          </div>
        </header>

        <main className="page-content">
          {dataError && (
            <div className="alert-banner error" role="alert">
              {dataError}
            </div>
          )}
          {page === 'dashboard' && (
            <>
              <CyberShieldHero />

              <form onSubmit={(e) => handleScanSubmit(e, true)} className="card" style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                <input
                  className="input"
                  style={{ flex: '1 1 320px' }}
                  placeholder="Enter URL to analyze safely (e.g. https://example.com/login)"
                  value={scanInput}
                  onChange={(e) => setScanInput(e.target.value)}
                />
                <button className="btn btn-primary" type="submit" disabled={scanning}>
                  {scanning ? 'Scanning...' : 'Scan URL'}
                </button>
              </form>
              {scanError && <div className="alert-banner error">{scanError}</div>}

              {!dashboard ? (
                <div className="card">Loading live dashboard metrics...</div>
              ) : (
                <>
                  <div className="grid-4">
                    <div className="card">
                      <div className="metric-label">Total Scans</div>
                      <div className="metric-value mono">{dashboard.stats.totalScans}</div>
                      <div className="metric-foot">{dashboard.stats.scansToday || 0} today</div>
                    </div>
                    <div className="card">
                      <div className="metric-label">High / Critical</div>
                      <div className="metric-value mono" style={{ color: 'var(--color-critical)' }}>
                        {(dashboard.stats.highCount || 0) + (dashboard.stats.criticalCount || 0)}
                      </div>
                      <div className="metric-foot">Critical: {dashboard.stats.criticalCount || 0}</div>
                    </div>
                    <div className="card">
                      <div className="metric-label">Unique Public IPs</div>
                      <div className="metric-value mono">{dashboard.stats.uniqueIps}</div>
                      <div className="metric-foot">{dashboard.stats.uniqueAsns} unique ASNs</div>
                    </div>
                    <div className="card">
                      <div className="metric-label">Observed Domains</div>
                      <div className="metric-value mono">{dashboard.observedDomains?.length || 0}</div>
                      <div className="metric-foot">User-scoped live data</div>
                    </div>
                  </div>

                  <div className="grid-2">
                    <div className="card">
                      <div className="card-header">
                        <h3 className="card-title">5-Band Risk Distribution</h3>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                        {(dashboard.riskDistribution || []).map((b: any) => {
                          const total = Math.max(dashboard.stats.totalScans, 1);
                          const pct = Math.round((b.count / total) * 100);
                          return (
                            <div key={b.level} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                              <div style={{ width: 92 }}>
                                <RiskBadge level={b.level} />
                              </div>
                              <div className="progress-track" style={{ flex: 1 }}>
                                <div className="progress-fill" style={{ width: `${pct}%`, background: 'var(--color-high)' }} />
                              </div>
                              <span className="mono" style={{ width: 32, textAlign: 'right', fontSize: 12 }}>
                                {b.count}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    <div className="card">
                      <div className="card-header">
                        <h3 className="card-title">
                          <Activity size={16} color="var(--color-safe)" />
                          7-Day Scan Trend & Top Indicators
                        </h3>
                      </div>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', height: 80, marginBottom: 14 }}>
                        {(dashboard.sevenDayTrend || []).map((d: any) => (
                          <div key={d.date} style={{ flex: 1, textAlign: 'center' }}>
                            <div
                              className="mono"
                              style={{
                                height: `${Math.max(8, Math.min(60, d.count * 14))}px`,
                                background: 'var(--color-high)',
                                borderRadius: 4,
                                marginBottom: 4,
                              }}
                              title={`${d.date}: ${d.count}`}
                            />
                            <div style={{ fontSize: 10, color: 'var(--text-secondary)' }}>{d.date.slice(5)}</div>
                          </div>
                        ))}
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {(dashboard.frequentIndicators || []).length === 0 ? (
                          <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                            No scans yet. Submit a URL above to populate live metrics.
                          </span>
                        ) : (
                          dashboard.frequentIndicators.map((ind: any) => (
                            <span key={ind.id} className="badge">
                              {ind.name}: <strong className="mono">{ind.count}</strong>
                            </span>
                          ))
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="card">
                    <div className="card-header">
                      <h3 className="card-title">Recent Scans</h3>
                    </div>
                    {scans.length === 0 ? (
                      <p className="card-subtitle">No scans recorded for your account yet.</p>
                    ) : (
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Domain</th>
                              <th>Risk</th>
                              <th>URL (plain text)</th>
                              <th>Scanned At</th>
                            </tr>
                          </thead>
                          <tbody>
                            {scans.slice(0, 10).map((s) => (
                              <tr
                                key={s.id}
                                onClick={() => {
                                  setActiveScan(s);
                                  setPage('scanner');
                                }}
                                style={{ cursor: 'pointer' }}
                              >
                                <td className="mono">{s.submittedDomain}</td>
                                <td>
                                  <RiskBadge level={s.riskLevel} score={s.riskScore} />
                                </td>
                                <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                                  {s.normalizedUrl}
                                </td>
                                <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                                  {new Date(s.createdAt).toLocaleString()}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </>
              )}
            </>
          )}

          {page === 'scanner' && (
            <>
              <form onSubmit={(e) => handleScanSubmit(e, false)} className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                  <input
                    className="input"
                    style={{ flex: '1 1 320px' }}
                    placeholder="Enter URL (e.g. http://192.0.2.45/verify/account.php)"
                    value={scanInput}
                    onChange={(e) => setScanInput(e.target.value)}
                  />
                  <button className="btn btn-primary" type="submit" disabled={scanning}>
                    {scanning ? 'Analyzing...' : 'Run Security Scan'}
                  </button>
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: 'var(--text-secondary)' }}>
                  <input
                    type="checkbox"
                    checked={checkRedirects}
                    onChange={(e) => setCheckRedirects(e.target.checked)}
                  />
                  Inspect HTTP redirect header safely (HEAD without following; skipped for private/internal hosts)
                </label>
              </form>

              {scanError && <div className="alert-banner error">{scanError}</div>}

              {activeScan ? (
                <>
                  <div className="card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                    <div>
                      <div className="mono" style={{ fontSize: 14, fontWeight: 600 }}>
                        {activeScan.normalizedUrl}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                        Domain: <span className="mono">{activeScan.submittedDomain}</span> · Root:{' '}
                        <span className="mono">{activeScan.rootDomain}</span>
                      </div>
                    </div>
                    <PdfReportButton scan={activeScan} />
                  </div>

                  {activeScan.networkSkipped && (
                    <div className="alert-banner">
                      <strong>Network checks skipped:</strong> {activeScan.networkSkippedReason}
                    </div>
                  )}

                  <ExplainablePanel result={activeScan.indicators} />
                  <SimilarExamplesPanel examples={activeScan.similarExamples} />
                  <RelationshipGraph graph={activeScan.relationshipGraph} />
                  {activeScan.timeline && <ThreatTimelineView timeline={activeScan.timeline} />}
                </>
              ) : (
                <div className="card">
                  <p className="card-subtitle">Submit a URL above or select a scan from the Dashboard to inspect details.</p>
                </div>
              )}
            </>
          )}

          {page === 'relationships' && (
            <>
              {scans.length > 0 && (
                <div className="card" style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <label style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Select Scan:</label>
                  <select
                    className="input"
                    style={{ maxWidth: 420 }}
                    value={selectedGraphScan?.id || ''}
                    onChange={(e) => setSelectedGraphScanId(e.target.value)}
                  >
                    {scans.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.submittedDomain} ({s.riskScore}/100)
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <RelationshipGraph
                graph={selectedGraphScan?.relationshipGraph || { nodes: [], edges: [] }}
              />
            </>
          )}

          {page === 'ip-intel' && (
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Observed IP Intelligence</h3>
                <span className="badge">{ips.length} IP(s)</span>
              </div>
              {ips.length === 0 ? (
                <p className="card-subtitle">No public IP observations recorded yet.</p>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>IP Address</th>
                        <th>ASN</th>
                        <th>Hosting / ISP</th>
                        <th>Location</th>
                        <th>Domains</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ips.map((ip) => (
                        <tr key={ip.ip}>
                          <td className="mono">{ip.ip}</td>
                          <td className="mono">{ip.asn || 'Unknown'}</td>
                          <td>{ip.hostingProvider || ip.isp || 'Unknown'}</td>
                          <td>{[ip.city, ip.country].filter(Boolean).join(', ') || 'Unknown'}</td>
                          <td className="mono">{(ip.domains || []).join(', ')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {page === 'timeline' && (
            <>
              {timelines.length > 0 && (
                <div className="card" style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <label style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Domain:</label>
                  <select
                    className="input"
                    style={{ maxWidth: 420 }}
                    value={selectedTimeline?.domain || ''}
                    onChange={(e) => setSelectedTimelineDomain(e.target.value)}
                  >
                    {timelines.map((t) => (
                      <option key={t.domain} value={t.domain}>
                        {t.domain} ({t.totalObservations} obs)
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <ThreatTimelineView
                timeline={
                  selectedTimeline || {
                    domain: 'None',
                    totalObservations: 0,
                    hasHistoricalData: false,
                    observations: [],
                    changesSummary: [],
                  }
                }
              />
            </>
          )}

          {page === 'reference' && <ReferenceLibraryView />}

          {page === 'settings' && (
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Threat Intelligence & Timeout Settings</h3>
              </div>
              {settingsMsg && (
                <div className="alert-banner" style={{ marginBottom: 12 }}>
                  {settingsMsg}
                </div>
              )}
              <form onSubmit={handleSaveSettings} style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 520 }}>
                <label style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                  VirusTotal API Key ({settings?.virustotal_api_key?.configured ? settings.virustotal_api_key.masked : 'not configured'})
                  <input
                    className="input"
                    type="password"
                    placeholder="Enter new VirusTotal API key"
                    onChange={(e) => setSettingsForm({ ...settingsForm, virustotal_api_key: e.target.value })}
                  />
                </label>
                <label style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                  AbuseIPDB API Key ({settings?.abuseipdb_api_key?.configured ? settings.abuseipdb_api_key.masked : 'not configured'})
                  <input
                    className="input"
                    type="password"
                    placeholder="Enter new AbuseIPDB API key"
                    onChange={(e) => setSettingsForm({ ...settingsForm, abuseipdb_api_key: e.target.value })}
                  />
                </label>
                <label style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                  Google Safe Browsing API Key ({settings?.safe_browsing_api_key?.configured ? settings.safe_browsing_api_key.masked : 'not configured'})
                  <input
                    className="input"
                    type="password"
                    placeholder="Enter new Safe Browsing API key"
                    onChange={(e) => setSettingsForm({ ...settingsForm, safe_browsing_api_key: e.target.value })}
                  />
                </label>
                <label style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                  IPinfo Token ({settings?.ipinfo_token?.configured ? settings.ipinfo_token.masked : 'not configured'})
                  <input
                    className="input"
                    type="password"
                    placeholder="Enter new IPinfo token"
                    onChange={(e) => setSettingsForm({ ...settingsForm, ipinfo_token: e.target.value })}
                  />
                </label>
                <button className="btn btn-primary" type="submit" style={{ alignSelf: 'flex-start' }}>
                  Save Settings
                </button>
              </form>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
