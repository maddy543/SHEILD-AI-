import React, { useEffect, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { Search, ShieldAlert, Eye, RefreshCw } from 'lucide-react';
import { apiFetch } from '../lib/api.ts';
import { cn, formatRelativeTime } from '../lib/utils.ts';
import type { SecurityLogItem, SecurityOverviewData } from '../types/app.ts';
import { Button, Card, Dialog, Input, Select } from './ui/primitives.tsx';

export function SecurityMonitorView({ darkMode }: { darkMode: boolean }) {
  const [overview, setOverview] = useState<SecurityOverviewData | null>(null);
  const [logs, setLogs] = useState<SecurityLogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState('all');
  const [blockedFilter, setBlockedFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [selectedLog, setSelectedLog] = useState<SecurityLogItem | null>(null);

  const loadData = async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams({
        severity: severityFilter,
        blocked: blockedFilter,
        q: search.trim(),
      });
      const [ovData, logData] = await Promise.all([
        apiFetch<SecurityOverviewData>('/api/security/overview'),
        apiFetch<{ logs: SecurityLogItem[] }>(`/api/security/logs?${qs.toString()}`),
      ]);
      setOverview(ovData);
      setLogs(logData.logs);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load security monitoring data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severityFilter, blockedFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void loadData();
  };

  const gridStroke = darkMode ? '#1e293b' : '#e2e8f0';
  const tickFill = darkMode ? '#94a3b8' : '#64748b';

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Security Monitor
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Audit blocked attacks, ingestion quarantines, unauthorized retrieval attempts, and governance changes.
          </p>
        </div>
        <Button variant="outline" onClick={() => void loadData()} disabled={loading}>
          <RefreshCw className="h-4 w-4" />
          Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/35 px-4 py-3 text-sm text-red-800 dark:text-red-300">
          {error}
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Blocked Threats</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-red-700 dark:text-red-400">
            {overview?.kpis.totalBlocked ?? '—'}
          </p>
        </Card>
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">High & Critical Events</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-amber-700 dark:text-amber-400">
            {overview?.kpis.highCriticalEvents ?? '—'}
          </p>
        </Card>
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Quarantined Sources</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {overview?.kpis.quarantinedDocuments ?? '—'}
          </p>
        </Card>
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Lab Defense Rate</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-teal-700 dark:text-teal-400">
            {overview ? `${overview.kpis.defensePassRate}%` : '—'}
          </p>
        </Card>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Card className="lg:col-span-7 p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Security Events (Last 7 Days)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Daily breakdown of blocked attacks versus governance events.
            </p>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={overview?.timeline ?? []} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                <XAxis dataKey="day" tick={{ fill: tickFill, fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: tickFill, fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: darkMode ? '#0f172a' : '#ffffff',
                    borderColor: gridStroke,
                    borderRadius: 6,
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="blocked" name="Blocked" fill={darkMode ? '#f87171' : '#b91c1c'} radius={[3, 3, 0, 0]} />
                <Bar dataKey="allowed" name="Governance" fill={darkMode ? '#2dd4bf' : '#0f766e'} radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card className="lg:col-span-5 p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Blocked Events by Attack Vector
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Distribution of threats neutralized by SHIELD AI layers.
            </p>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={overview?.byVector ?? []}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 8, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: tickFill, fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis
                  dataKey="vector"
                  type="category"
                  width={130}
                  tick={{ fill: tickFill, fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: darkMode ? '#0f172a' : '#ffffff',
                    borderColor: gridStroke,
                    borderRadius: 6,
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" name="Blocked" fill={darkMode ? '#14b8a6' : '#0f766e'} radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      {/* Filter Toolbar */}
      <form onSubmit={handleSearchSubmit} className="flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter audit logs by vector, user email, event, or payload…"
            className="pl-9"
          />
        </div>
        <div className="flex gap-2">
          <Select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="w-36"
            aria-label="Severity filter"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <Select
            value={blockedFilter}
            onChange={(e) => setBlockedFilter(e.target.value)}
            className="w-36"
            aria-label="Action filter"
          >
            <option value="all">All Actions</option>
            <option value="blocked">Blocked Only</option>
            <option value="allowed">Allowed Only</option>
          </Select>
          <Button type="submit" variant="outline">
            Filter
          </Button>
        </div>
      </form>

      {/* Audit Log Table */}
      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/40 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Severity</th>
                <th className="px-4 py-3 font-medium">Attack Vector / Event</th>
                <th className="px-4 py-3 font-medium">User</th>
                <th className="px-4 py-3 font-medium">Action</th>
                <th className="px-4 py-3 font-medium text-right">Time</th>
                <th className="px-4 py-3 font-medium text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading ? (
                [1, 2, 3, 4].map((i) => (
                  <tr key={i}>
                    <td colSpan={6} className="px-4 py-4">
                      <div className="h-4 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-slate-500 dark:text-slate-400">
                    No audit records match your filters.
                  </td>
                </tr>
              ) : (
                logs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={cn(
                          'font-medium capitalize',
                          log.severity === 'critical'
                            ? 'text-red-700 dark:text-red-400'
                            : log.severity === 'high'
                            ? 'text-amber-700 dark:text-amber-400'
                            : log.severity === 'medium'
                            ? 'text-slate-800 dark:text-slate-200'
                            : 'text-slate-500 dark:text-slate-400'
                        )}
                      >
                        {log.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3 max-w-md">
                      <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {log.attackVector || log.eventType}
                      </p>
                      <p className="text-slate-500 dark:text-slate-400 truncate">
                        {log.description}
                      </p>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap text-slate-600 dark:text-slate-300">
                      {log.userEmail || 'system'}
                      {log.userRole && (
                        <span className="ml-1.5 text-slate-400">({log.userRole})</span>
                      )}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={cn(
                          'font-medium',
                          log.blocked
                            ? 'text-red-700 dark:text-red-400'
                            : 'text-teal-700 dark:text-teal-400'
                        )}
                      >
                        {log.blocked ? 'Blocked' : 'Logged'}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap text-slate-500 dark:text-slate-400 tabular-nums">
                      {formatRelativeTime(log.createdAt)}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <Button variant="ghost" size="sm" onClick={() => setSelectedLog(log)}>
                        <Eye className="h-3.5 w-3.5" />
                        View
                      </Button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Log Payload Inspection Dialog */}
      <Dialog
        open={Boolean(selectedLog)}
        onClose={() => setSelectedLog(null)}
        title="Security Event Detail"
        description={selectedLog ? `${selectedLog.attackVector || selectedLog.eventType} · ${new Date(selectedLog.createdAt).toLocaleString()}` : undefined}
      >
        {selectedLog && (
          <div className="space-y-4 text-sm">
            <div className="grid grid-cols-2 gap-4 rounded-md border border-slate-200 dark:border-slate-800 p-3.5 text-xs">
              <div>
                <p className="text-slate-500 dark:text-slate-400">Severity</p>
                <p className="mt-0.5 font-medium capitalize">{selectedLog.severity}</p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">Outcome</p>
                <p className="mt-0.5 font-medium">{selectedLog.blocked ? 'Blocked' : 'Allowed / Logged'}</p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">Actor Email</p>
                <p className="mt-0.5 font-medium">{selectedLog.userEmail || 'System Scanner'}</p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">Verified Role</p>
                <p className="mt-0.5 font-medium capitalize">{selectedLog.userRole || 'system'}</p>
              </div>
            </div>

            <div className="space-y-1">
              <p className="text-xs font-medium text-slate-700 dark:text-slate-300">Summary</p>
              <p className="text-sm text-slate-800 dark:text-slate-200 leading-relaxed">
                {selectedLog.description}
              </p>
            </div>

            {selectedLog.payloadSnippet && (
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                  <ShieldAlert className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                  Captured Payload Snippet
                </p>
                <pre className="whitespace-pre-wrap rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/70 p-3 font-mono text-xs text-slate-800 dark:text-slate-200">
                  {selectedLog.payloadSnippet}
                </pre>
              </div>
            )}
          </div>
        )}
      </Dialog>
    </div>
  );
}
