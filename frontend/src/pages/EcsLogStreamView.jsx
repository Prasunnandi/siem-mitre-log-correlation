import React, { useState } from 'react';
import { 
  Terminal, 
  Search, 
  Filter, 
  ArrowRight, 
  ShieldAlert, 
  Server, 
  Database,
  Radio,
  Clock
} from 'lucide-react';

export default function EcsLogStreamView({ logs }) {
  const [search, setSearch] = useState('');
  const [filterSource, setFilterSource] = useState('ALL');

  const filtered = logs.filter(l => {
    const matchesSource = filterSource === 'ALL' || l.source === filterSource;
    const matchesSearch = l.rule.toLowerCase().includes(search.toLowerCase()) ||
                          l.host.toLowerCase().includes(search.toLowerCase()) ||
                          l.srcIp.includes(search) ||
                          l.user.toLowerCase().includes(search.toLowerCase());
    return matchesSource && matchesSearch;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center space-x-2">
            <Terminal className="w-5 h-5 text-amber-400" />
            <span>ECS Normalized Log Stream Explorer</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Raw event telemetry normalized into Elastic Common Schema (ECS v8.11) attributes.
          </p>
        </div>

        <div className="flex items-center space-x-2 text-xs">
          <input
            type="text"
            placeholder="Search host, user, IP, rule..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="bg-slate-900 border border-slate-800 text-slate-200 px-3 py-1.5 rounded-lg w-56 focus:outline-none focus:border-amber-500"
          />

          <select
            value={filterSource}
            onChange={(e) => setFilterSource(e.target.value)}
            className="bg-slate-900 border border-slate-800 text-slate-300 px-2.5 py-1.5 rounded-lg focus:outline-none focus:border-amber-500"
          >
            <option value="ALL">All Sources</option>
            <option value="win_event_security">Windows EventLog</option>
            <option value="linux_auth">Linux Auth / Syslog</option>
            <option value="aws_cloudtrail">AWS CloudTrail</option>
            <option value="zeek_dns">Zeek Network</option>
            <option value="suricata_ids">Suricata IDS</option>
          </select>
        </div>
      </div>

      {/* Log Table Container */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950/80 border-b border-slate-800 text-slate-400 font-mono text-[11px]">
                <th className="py-3 px-4 font-semibold">Timestamp</th>
                <th className="py-3 px-4 font-semibold">Event ID</th>
                <th className="py-3 px-4 font-semibold">Log Source</th>
                <th className="py-3 px-4 font-semibold">Host / Asset</th>
                <th className="py-3 px-4 font-semibold">Src ➔ Dst IP</th>
                <th className="py-3 px-4 font-semibold">User</th>
                <th className="py-3 px-4 font-semibold">Technique</th>
                <th className="py-3 px-4 font-semibold text-right">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
              {filtered.map((log) => {
                const isCritical = log.severity === 'CRITICAL';

                return (
                  <tr key={log.eventId} className="hover:bg-slate-800/40 transition">
                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-3 px-4 font-bold text-amber-400">
                      {log.eventId}
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                        {log.source}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-200">
                      {log.host}
                    </td>
                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                      <span className="text-slate-300">{log.srcIp}</span>
                      <span className="text-slate-600 mx-1">➔</span>
                      <span className="text-slate-400">{log.destIp}</span>
                    </td>
                    <td className="py-3 px-4 text-cyan-400">
                      {log.user}
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-amber-300 font-semibold">{log.technique}</span>
                      <span className="text-slate-500 block text-[10px] truncate max-w-[140px]">{log.rule}</span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <span className={`px-2 py-0.5 rounded font-bold ${
                        isCritical ? 'bg-rose-500/20 text-rose-300' : 'bg-amber-500/20 text-amber-300'
                      }`}>
                        {log.incidentScore}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
