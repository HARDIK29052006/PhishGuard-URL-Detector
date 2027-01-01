import { useState, useCallback, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import Header from './components/Header';
import URLScanner from './components/URLScanner';
import Dashboard from './components/Dashboard';
import History from './components/History';
import Dataset from './components/Dataset';
import HowItWorks from './components/HowItWorks';
import { ScanHistory } from './types';
import { Shield, Heart, Database, RefreshCw, AlertTriangle } from 'lucide-react';

interface SqlRuleHit {
  rule_name: string;
  points_added: number;
  reason: string;
}

interface SqlScanResponse {
  scan_id: number;
  url: string;
  domain: string;
  risk_score: number;
  verdict: 'Safe' | 'Suspicious' | 'Phishing';
  threat_category: string;
  reasons: string[];
  hits: SqlRuleHit[];
  scanned_at: string;
}

interface RecentScanRow {
  scan_id: number;
  url: string;
  domain: string;
  risk_score: number;
  verdict: 'Safe' | 'Suspicious' | 'Phishing';
  threat_category: string;
  scanned_at: string;
}

interface VerdictSummaryRow {
  verdict: 'Safe' | 'Suspicious' | 'Phishing';
  total_scans: number;
  avg_risk_score: number;
}

interface TopRuleRow {
  rule_name: string;
  times_triggered: number;
  total_points: number;
}

interface RepeatDomainRow {
  domain: string;
  scan_count: number;
  max_risk: number;
}

interface SqlStatsResponse {
  recentScans: RecentScanRow[];
  verdictSummary: VerdictSummaryRow[];
  topRules: TopRuleRow[];
  repeatHighRiskDomains: RepeatDomainRow[];
}

function getVerdictBadgeClass(verdict: string): string {
  if (verdict === 'Phishing') {
    return 'bg-rose-500/15 text-rose-400 border border-rose-500/30';
  }
  if (verdict === 'Suspicious') {
    return 'bg-amber-500/15 text-amber-400 border border-amber-500/30';
  }
  return 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30';
}

export default function App() {
  const [activeTab, setActiveTab] = useState('scanner');
  const [history, setHistory] = useState<ScanHistory[]>([]);
  const [sqlStats, setSqlStats] = useState<SqlStatsResponse | null>(null);
  const [lastSqlScan, setLastSqlScan] = useState<SqlScanResponse | null>(null);
  const [sqlLoading, setSqlLoading] = useState(false);
  const [sqlSaving, setSqlSaving] = useState(false);
  const [sqlError, setSqlError] = useState<string | null>(null);

  const loadSqlStats = useCallback(async () => {
    setSqlLoading(true);
    setSqlError(null);
    try {
      const res = await fetch('/api/stats');
      const text = await res.text();
      let data: unknown = null;
      try {
        data = JSON.parse(text);
      } catch {
        throw new Error('SQL API response could not be parsed. Verify Vercel deployment.');
      }

      if (!res.ok) {
        const msg =
          typeof data === 'object' && data !== null && 'error' in data
            ? String((data as { error: unknown }).error)
            : 'Failed to load SQL stats.';
        throw new Error(msg);
      }

      setSqlStats(data as SqlStatsResponse);
    } catch (err) {
      setSqlError(err instanceof Error ? err.message : 'Unable to connect to PostgreSQL API.');
    } finally {
      setSqlLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSqlStats();
  }, [loadSqlStats]);

  const handleScanComplete = useCallback(
    (result: ScanHistory) => {
      setHistory(prev => [result, ...prev]);

      void (async () => {
        setSqlSaving(true);
        setSqlError(null);
        try {
          const res = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: result.url }),
          });
          const text = await res.text();
          let data: unknown = null;
          try {
            data = JSON.parse(text);
          } catch {
            throw new Error('Scan API response could not be parsed.');
          }

          if (!res.ok) {
            const msg =
              typeof data === 'object' && data !== null && 'error' in data
                ? String((data as { error: unknown }).error)
                : 'Failed to save scan to PostgreSQL.';
            throw new Error(msg);
          }

          setLastSqlScan(data as SqlScanResponse);
          await loadSqlStats();
        } catch (err) {
          setSqlError(err instanceof Error ? err.message : 'Error saving scan to database.');
        } finally {
          setSqlSaving(false);
        }
      })();
    },
    [loadSqlStats]
  );

  const clearHistory = useCallback(() => {
    setHistory([]);
  }, []);

  const pageVariants = {
    initial: { opacity: 0, y: 20 },
    animate: { opacity: 1, y: 0 },
    exit: { opacity: 0, y: -20 },
  };

  return (
    <div className="min-h-screen bg-dark-950 relative overflow-hidden">
      {/* Background Effects */}
      <div className="fixed inset-0 pointer-events-none">
        <div className="absolute top-0 left-1/4 w-96 h-96 bg-primary-600/5 rounded-full blur-3xl" />
        <div className="absolute bottom-0 right-1/4 w-96 h-96 bg-cyan-600/5 rounded-full blur-3xl" />
        <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] bg-primary-900/3 rounded-full blur-3xl" />
        {/* Grid pattern */}
        <div
          className="absolute inset-0 opacity-[0.015]"
          style={{
            backgroundImage: `linear-gradient(rgba(99, 102, 241, 0.3) 1px, transparent 1px),
                              linear-gradient(90deg, rgba(99, 102, 241, 0.3) 1px, transparent 1px)`,
            backgroundSize: '50px 50px',
          }}
        />
      </div>

      {/* Header */}
      <Header activeTab={activeTab} setActiveTab={setActiveTab} />

      {/* Main Content */}
      <main className="relative z-10 pt-24 pb-16 px-4 sm:px-6 max-w-7xl mx-auto">
        <AnimatePresence mode="wait">
          {activeTab === 'scanner' && (
            <motion.div
              key="scanner"
              variants={pageVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              transition={{ duration: 0.3 }}
            >
              <URLScanner onScanComplete={handleScanComplete} />
            </motion.div>
          )}

          {activeTab === 'dashboard' && (
            <motion.div
              key="dashboard"
              variants={pageVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              transition={{ duration: 0.3 }}
            >
              <Dashboard history={history} />
            </motion.div>
          )}

          {activeTab === 'history' && (
            <motion.div
              key="history"
              variants={pageVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              transition={{ duration: 0.3 }}
            >
              <History history={history} onClear={clearHistory} />
            </motion.div>
          )}

          {activeTab === 'dataset' && (
            <motion.div
              key="dataset"
              variants={pageVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              transition={{ duration: 0.3 }}
            >
              <Dataset />
            </motion.div>
          )}

          {activeTab === 'about' && (
            <motion.div
              key="about"
              variants={pageVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              transition={{ duration: 0.3 }}
            >
              <HowItWorks />
            </motion.div>
          )}
        </AnimatePresence>

        {/* Live PostgreSQL (Neon) Analytics Panel */}
        <section className="mt-10 rounded-2xl border border-dark-800/50 bg-white/[0.03] backdrop-blur-sm p-5 sm:p-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-primary-500 to-cyan-500 flex items-center justify-center">
                <Database className="w-4 h-4 text-white" />
              </div>
              <div>
                <h2 className="text-base sm:text-lg font-semibold text-white">
                  PostgreSQL Live Analytics
                </h2>
                <p className="text-xs text-gray-400">
                  Rule-based checks + Neon SQL tables (`url_scans`, `flagged_domains`, `scan_rule_hits`)
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void loadSqlStats()}
              disabled={sqlLoading || sqlSaving}
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium bg-white/5 hover:bg-white/10 text-gray-200 border border-white/10 transition disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${sqlLoading ? 'animate-spin' : ''}`} />
              {sqlSaving ? 'Saving scan...' : sqlLoading ? 'Refreshing...' : 'Refresh SQL Data'}
            </button>
          </div>

          {sqlError && (
            <div className="mb-5 flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-300">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{sqlError}</span>
            </div>
          )}

          {lastSqlScan && (
            <div className="mb-6 rounded-xl border border-indigo-500/30 bg-indigo-500/10 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <p className="text-xs font-medium text-indigo-300">
                  Last SQL-Verified Scan (ID #{lastSqlScan.scan_id})
                </p>
                <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${getVerdictBadgeClass(lastSqlScan.verdict)}`}>
                  {lastSqlScan.verdict} · {lastSqlScan.risk_score}/100
                </span>
              </div>
              <p className="text-xs text-gray-200 break-all mb-2">
                {lastSqlScan.url} <span className="text-gray-400">({lastSqlScan.threat_category})</span>
              </p>
              {lastSqlScan.hits.length === 0 ? (
                <p className="text-xs text-emerald-400">No suspicious rules triggered.</p>
              ) : (
                <ul className="space-y-1 text-xs text-gray-300 list-disc list-inside">
                  {lastSqlScan.hits.map((hit, idx) => (
                    <li key={`${hit.rule_name}-${idx}`}>
                      <span className="text-white font-medium">{hit.rule_name}</span> (+{hit.points_added}): {hit.reason}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
            <div className="rounded-xl border border-white/10 bg-white/[0.02] p-4">
              <p className="text-xs font-medium text-gray-400 mb-3">
                Verdict Summary (GROUP BY + COUNT + AVG)
              </p>
              {sqlStats && sqlStats.verdictSummary.length > 0 ? (
                <div className="space-y-2">
                  {sqlStats.verdictSummary.map(row => (
                    <div key={row.verdict} className="flex items-center justify-between text-xs">
                      <span className={`px-2 py-0.5 rounded-full font-medium ${getVerdictBadgeClass(row.verdict)}`}>
                        {row.verdict}
                      </span>
                      <span className="text-gray-200">
                        {row.total_scans} scans · avg {row.avg_risk_score}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-gray-500">No scan records saved yet.</p>
              )}
            </div>

            <div className="rounded-xl border border-white/10 bg-white/[0.02] p-4">
              <p className="text-xs font-medium text-gray-400 mb-3">
                Top Triggered Rules (GROUP BY + SUM)
              </p>
              {sqlStats && sqlStats.topRules.length > 0 ? (
                <div className="space-y-2">
                  {sqlStats.topRules.map(row => (
                    <div key={row.rule_name} className="flex items-center justify-between text-xs gap-2">
                      <span className="text-gray-200 truncate">{row.rule_name}</span>
                      <span className="text-gray-400 whitespace-nowrap">
                        {row.times_triggered}x · {row.total_points} pts
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-gray-500">No rule hits recorded yet.</p>
              )}
            </div>

            <div className="rounded-xl border border-white/10 bg-white/[0.02] p-4">
              <p className="text-xs font-medium text-gray-400 mb-3">
                Repeat High-Risk Domains (HAVING)
              </p>
              {sqlStats && sqlStats.repeatHighRiskDomains.length > 0 ? (
                <div className="space-y-2">
                  {sqlStats.repeatHighRiskDomains.map(row => (
                    <div key={row.domain} className="flex items-center justify-between text-xs gap-2">
                      <span className="text-rose-300 truncate">{row.domain}</span>
                      <span className="text-gray-400 whitespace-nowrap">
                        {row.scan_count}x · max {row.max_risk}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-gray-500">
                  Scan a risky domain 2+ times (score 60+) to populate.
                </p>
              )}
            </div>
          </div>

          <div className="rounded-xl border border-white/10 bg-white/[0.02] overflow-hidden">
            <div className="px-4 py-3 border-b border-white/10">
              <p className="text-xs font-medium text-gray-300">
                Recent SQL Scans (LEFT JOIN flagged_domains + COALESCE)
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-gray-400 border-b border-white/10 bg-white/[0.02]">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">ID</th>
                    <th className="py-2.5 px-4 font-medium">Domain</th>
                    <th className="py-2.5 px-4 font-medium">Score</th>
                    <th className="py-2.5 px-4 font-medium">Verdict</th>
                    <th className="py-2.5 px-4 font-medium">Threat Category</th>
                    <th className="py-2.5 px-4 font-medium">Scanned At</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 text-gray-200">
                  {sqlStats && sqlStats.recentScans.length > 0 ? (
                    sqlStats.recentScans.map(row => (
                      <tr key={row.scan_id} className="hover:bg-white/[0.02]">
                        <td className="py-2.5 px-4 text-gray-400">#{row.scan_id}</td>
                        <td className="py-2.5 px-4 break-all max-w-[220px]">{row.domain}</td>
                        <td className="py-2.5 px-4">{row.risk_score}/100</td>
                        <td className="py-2.5 px-4">
                          <span className={`px-2 py-0.5 rounded-full font-medium ${getVerdictBadgeClass(row.verdict)}`}>
                            {row.verdict}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-gray-300">{row.threat_category}</td>
                        <td className="py-2.5 px-4 text-gray-400 whitespace-nowrap">
                          {new Date(row.scanned_at).toLocaleString()}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6} className="py-4 px-4 text-center text-gray-500">
                        No records in PostgreSQL yet. Scan any URL above to save your first row.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="relative z-10 border-t border-dark-800/50 py-8 px-4">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-primary-500 to-cyan-500 flex items-center justify-center">
              <Shield className="w-4 h-4 text-white" />
            </div>
            <div>
              <p className="text-sm font-semibold gradient-text">PhishGuard AI</p>
              <p className="text-xs text-dark-500">Rule-Based &amp; PostgreSQL Phishing Detection</p>
            </div>
          </div>
          <p className="text-xs text-dark-500 flex items-center gap-1">
            Made with <Heart className="w-3 h-3 text-danger-400" /> for a safer internet
          </p>
          <p className="text-xs text-dark-600">
            © 2027 PhishGuard AI. Educational purposes only.
          </p>
        </div>
      </footer>
    </div>
  );
}
