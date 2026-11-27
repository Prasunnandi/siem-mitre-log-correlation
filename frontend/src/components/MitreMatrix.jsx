import React, { useState, useMemo } from 'react';

/**
 * Interactive MITRE ATT&CK Enterprise Matrix Navigator
 * Renders tactical matrix columns with technique detection heatmaps,
 * hit count badges, severity indicators, and threat correlation drilldowns.
 */

const MITRE_TACTICS_DATA = [
  {
    id: 'TA0001',
    name: 'Initial Access',
    shortName: 'Init Access',
    techniques: [
      { id: 'T1190', name: 'Exploit Public-Facing App', hits: 34, severity: 'CRITICAL', topIp: '198.51.100.24' },
      { id: 'T1566', name: 'Phishing: Spearphishing Link', hits: 18, severity: 'HIGH', topIp: '203.0.113.88' },
      { id: 'T1078', name: 'Valid Accounts: Cloud Admin', hits: 7, severity: 'MEDIUM', topIp: '192.0.2.14' }
    ]
  },
  {
    id: 'TA0002',
    name: 'Execution',
    shortName: 'Execution',
    techniques: [
      { id: 'T1059.001', name: 'PowerShell / Obfuscated CLI', hits: 42, severity: 'CRITICAL', topIp: '10.0.4.15' },
      { id: 'T1053', name: 'Scheduled Task/Job: Cron', hits: 12, severity: 'MEDIUM', topIp: '10.0.4.22' },
      { id: 'T1204', name: 'User Execution: Malicious File', hits: 5, severity: 'LOW', topIp: '10.0.4.101' }
    ]
  },
  {
    id: 'TA0003',
    name: 'Persistence',
    shortName: 'Persistence',
    techniques: [
      { id: 'T1136', name: 'Create Account: Shadow Admin', hits: 8, severity: 'HIGH', topIp: '10.0.1.5' },
      { id: 'T1547', name: 'Boot / Logon Autostart Keys', hits: 3, severity: 'LOW', topIp: '10.0.2.80' },
      { id: 'T1098', name: 'Account Manipulation: MFA Reset', hits: 15, severity: 'HIGH', topIp: '198.51.100.10' }
    ]
  },
  {
    id: 'TA0004',
    name: 'Privilege Escalation',
    shortName: 'Priv Escalation',
    techniques: [
      { id: 'T1055', name: 'Process Injection: DLL Hijacking', hits: 26, severity: 'CRITICAL', topIp: '10.0.3.12' },
      { id: 'T1068', name: 'Exploitation for Priv Escalation', hits: 9, severity: 'HIGH', topIp: '10.0.3.44' },
      { id: 'T1548', name: 'Abuse Elevation: Sudo Bypass', hits: 4, severity: 'LOW', topIp: '10.0.1.18' }
    ]
  },
  {
    id: 'TA0005',
    name: 'Defense Evasion',
    shortName: 'Defense Evasion',
    techniques: [
      { id: 'T1027', name: 'Obfuscated Files or Information', hits: 31, severity: 'CRITICAL', topIp: '10.0.4.15' },
      { id: 'T1070', name: 'Indicator Removal: Cleared Logs', hits: 22, severity: 'HIGH', topIp: '10.0.2.100' },
      { id: 'T1036', name: 'Masquerading: Legitimate Name', hits: 6, severity: 'MEDIUM', topIp: '10.0.4.19' }
    ]
  },
  {
    id: 'TA0006',
    name: 'Credential Access',
    shortName: 'Cred Access',
    techniques: [
      { id: 'T1003', name: 'OS Credential Dumping: LSASS', hits: 39, severity: 'CRITICAL', topIp: '10.0.3.12' },
      { id: 'T1110', name: 'Brute Force: Password Spraying', hits: 58, severity: 'CRITICAL', topIp: '198.51.100.5' },
      { id: 'T1555', name: 'Credentials from Password Stores', hits: 11, severity: 'MEDIUM', topIp: '10.0.1.99' }
    ]
  },
  {
    id: 'TA0007',
    name: 'Discovery',
    shortName: 'Discovery',
    techniques: [
      { id: 'T1046', name: 'Network Service Discovery (Nmap)', hits: 64, severity: 'HIGH', topIp: '10.0.5.2' },
      { id: 'T1087', name: 'Account Discovery: Domain Admins', hits: 19, severity: 'MEDIUM', topIp: '10.0.3.15' },
      { id: 'T1082', name: 'System Information Discovery', hits: 14, severity: 'LOW', topIp: '10.0.4.88' }
    ]
  },
  {
    id: 'TA0008',
    name: 'Lateral Movement',
    shortName: 'Lateral Move',
    techniques: [
      { id: 'T1021.002', name: 'Remote Services: SMB/Admin Shares', hits: 27, severity: 'CRITICAL', topIp: '10.0.3.12' },
      { id: 'T1021.001', name: 'Remote Desktop Protocol (RDP)', hits: 17, severity: 'HIGH', topIp: '10.0.1.4' },
      { id: 'T1570', name: 'Lateral Tool Transfer (PsExec)', hits: 8, severity: 'MEDIUM', topIp: '10.0.3.50' }
    ]
  },
  {
    id: 'TA0010',
    name: 'Exfiltration',
    shortName: 'Exfiltration',
    techniques: [
      { id: 'T1041', name: 'Exfiltration Over C2 Channel', hits: 21, severity: 'CRITICAL', topIp: '198.51.100.99' },
      { id: 'T1567', name: 'Exfiltration to Cloud Storage', hits: 13, severity: 'HIGH', topIp: '198.51.100.99' },
      { id: 'T1020', name: 'Automated Exfiltration (Archive)', hits: 4, severity: 'LOW', topIp: '10.0.2.14' }
    ]
  }
];

export function MitreMatrix({
  tactics = MITRE_TACTICS_DATA,
  title = 'MITRE ATT&CK Enterprise Threat Matrix'
}) {
  const [searchQuery, setSearchQuery] = useState('');
  const [minHitsFilter, setMinHitsFilter] = useState(0);
  const [selectedTechnique, setSelectedTechnique] = useState(null);

  // Compute aggregate matrix metrics
  const stats = useMemo(() => {
    let totalTechniques = 0;
    let totalHits = 0;
    let criticalHits = 0;

    tactics.forEach((t) => {
      t.techniques.forEach((tech) => {
        totalTechniques++;
        totalHits += tech.hits;
        if (tech.severity === 'CRITICAL') criticalHits++;
      });
    });

    return {
      tacticCount: tactics.length,
      techniqueCount: totalTechniques,
      totalHits,
      criticalHits
    };
  }, [tactics]);

  // Color generator for heatmap cells
  const getCellStyling = (hits, severity) => {
    if (hits === 0) {
      return 'bg-slate-800/40 text-slate-500 border-slate-800';
    }
    if (hits >= 30 || severity === 'CRITICAL') {
      return 'bg-rose-950/40 text-rose-200 border-rose-500/40 hover:border-rose-400 hover:bg-rose-900/50';
    }
    if (hits >= 15 || severity === 'HIGH') {
      return 'bg-amber-950/40 text-amber-200 border-amber-500/40 hover:border-amber-400 hover:bg-amber-900/50';
    }
    if (hits >= 5 || severity === 'MEDIUM') {
      return 'bg-indigo-950/40 text-indigo-200 border-indigo-500/40 hover:border-indigo-400 hover:bg-indigo-900/50';
    }
    return 'bg-slate-800/80 text-slate-300 border-slate-700/60 hover:border-slate-500 hover:bg-slate-800';
  };

  const getBadgeColor = (hits, severity) => {
    if (hits >= 30 || severity === 'CRITICAL') return 'bg-rose-500 text-white shadow-sm shadow-rose-500/50';
    if (hits >= 15 || severity === 'HIGH') return 'bg-amber-500 text-slate-950 font-bold';
    if (hits >= 5 || severity === 'MEDIUM') return 'bg-indigo-500 text-white';
    return 'bg-slate-700 text-slate-300';
  };

  return (
    <div className="w-full bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl text-slate-100">
      {/* Header & Global KPIs */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-6 border-b border-slate-800 gap-4">
        <div>
          <div className="flex items-center gap-3">
            <span className="w-3 h-3 rounded-full bg-rose-500 animate-pulse shadow-md shadow-rose-500/50" />
            <h2 className="text-xl font-bold tracking-tight">{title}</h2>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Real-time security log correlation mapped against MITRE ATT&CK Enterprise tactics and attack techniques.
          </p>
        </div>

        {/* Global KPI Chips */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="bg-slate-800/80 border border-slate-700/60 px-3 py-1.5 rounded-xl text-center">
            <div className="text-[10px] text-slate-400 uppercase font-mono">Tactics</div>
            <div className="text-sm font-bold text-white font-mono">{stats.tacticCount}</div>
          </div>
          <div className="bg-slate-800/80 border border-slate-700/60 px-3 py-1.5 rounded-xl text-center">
            <div className="text-[10px] text-slate-400 uppercase font-mono">Techniques</div>
            <div className="text-sm font-bold text-slate-300 font-mono">{stats.techniqueCount}</div>
          </div>
          <div className="bg-slate-800/80 border border-slate-700/60 px-3 py-1.5 rounded-xl text-center">
            <div className="text-[10px] text-slate-400 uppercase font-mono">Correlated Hits</div>
            <div className="text-sm font-bold text-indigo-400 font-mono">{stats.totalHits}</div>
          </div>
          <div className="bg-rose-500/10 border border-rose-500/40 px-3 py-1.5 rounded-xl text-center text-rose-400">
            <div className="text-[10px] uppercase font-mono">Critical Techniques</div>
            <div className="text-sm font-bold font-mono">{stats.criticalHits}</div>
          </div>
        </div>
      </div>

      {/* Filter & Controls Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between py-4 gap-4 border-b border-slate-800/80">
        <div className="flex items-center gap-3 w-full sm:w-auto">
          <div className="relative flex-1 sm:w-64">
            <input
              type="text"
              placeholder="Search technique or ID (e.g. T1059)..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-2.5 top-2 text-xs text-slate-400 hover:text-white"
              >
                ✕
              </button>
            )}
          </div>

          <div className="flex items-center gap-2 bg-slate-800/60 px-3 py-1.5 rounded-xl border border-slate-700/50">
            <label className="text-xs text-slate-300 font-medium whitespace-nowrap">Min Hits:</label>
            <select
              value={minHitsFilter}
              onChange={(e) => setMinHitsFilter(Number(e.target.value))}
              className="bg-slate-900 border border-slate-700 rounded text-xs text-white px-2 py-0.5 focus:outline-none"
            >
              <option value="0">All (0+)</option>
              <option value="5">Active (5+)</option>
              <option value="15">High (15+)</option>
              <option value="25">Critical (25+)</option>
            </select>
          </div>
        </div>

        {/* Legend */}
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded bg-slate-800 border border-slate-700" /> Normal
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded bg-indigo-900/60 border border-indigo-500/50" /> Medium
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded bg-amber-900/60 border border-amber-500/50" /> High
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded bg-rose-900/60 border border-rose-500/50" /> Critical
          </span>
        </div>
      </div>

      {/* MITRE Navigator Grid */}
      <div className="overflow-x-auto mt-6 pb-4">
        <div className="grid grid-flow-col auto-cols-[170px] gap-3 min-w-max">
          {tactics.map((tactic) => (
            <div key={tactic.id} className="flex flex-col gap-2">
              {/* Tactic Column Header */}
              <div className="bg-slate-950/80 border border-slate-800 p-2.5 rounded-xl text-center">
                <div className="text-[10px] text-indigo-400 font-mono font-semibold">{tactic.id}</div>
                <div className="text-xs font-bold text-white tracking-tight truncate" title={tactic.name}>
                  {tactic.name}
                </div>
              </div>

              {/* Techniques in Tactic */}
              <div className="flex flex-col gap-2">
                {tactic.techniques
                  .filter((tech) => {
                    const matchesSearch =
                      !searchQuery ||
                      tech.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
                      tech.name.toLowerCase().includes(searchQuery.toLowerCase());
                    const matchesHits = tech.hits >= minHitsFilter;
                    return matchesSearch && matchesHits;
                  })
                  .map((tech) => (
                    <div
                      key={tech.id}
                      onClick={() => setSelectedTechnique({ ...tech, tacticName: tactic.name, tacticId: tactic.id })}
                      className={`cursor-pointer p-2.5 rounded-xl border transition-all duration-200 flex flex-col justify-between gap-2 shadow-sm ${getCellStyling(
                        tech.hits,
                        tech.severity
                      )}`}
                    >
                      <div className="flex items-start justify-between gap-1">
                        <span className="text-[10px] font-mono font-bold">{tech.id}</span>
                        <span className={`text-[10px] px-1.5 py-0.2 rounded-full font-mono ${getBadgeColor(tech.hits, tech.severity)}`}>
                          {tech.hits}
                        </span>
                      </div>
                      <div className="text-xs font-medium leading-snug line-clamp-2">
                        {tech.name}
                      </div>
                      {tech.hits > 0 && (
                        <div className="text-[10px] font-mono text-slate-400 flex items-center justify-between pt-1 border-t border-slate-800/40">
                          <span>Src:</span>
                          <span className="truncate">{tech.topIp}</span>
                        </div>
                      )}
                    </div>
                  ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Drilldown Drawer Modal */}
      {selectedTechnique && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-lg w-full p-6 shadow-2xl animate-in fade-in zoom-in-95">
            <div className="flex items-center justify-between pb-4 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <span className="text-xs font-mono bg-indigo-500/20 text-indigo-400 border border-indigo-500/30 px-2 py-0.5 rounded">
                  {selectedTechnique.id}
                </span>
                <span className="text-xs font-mono text-slate-400">
                  {selectedTechnique.tacticName} ({selectedTechnique.tacticId})
                </span>
              </div>
              <button
                onClick={() => setSelectedTechnique(null)}
                className="text-slate-400 hover:text-white text-sm"
              >
                ✕
              </button>
            </div>

            <div className="py-4">
              <h3 className="text-base font-bold text-white mb-2">{selectedTechnique.name}</h3>
              <p className="text-xs text-slate-300 leading-relaxed">
                Adversaries may execute this technique to establish footholds, elevate privileges, or move laterally within compromised corporate networks.
              </p>

              <div className="grid grid-cols-3 gap-3 my-4">
                <div className="bg-slate-950/60 p-3 rounded-xl border border-slate-800 text-center">
                  <div className="text-[10px] text-slate-400 uppercase font-mono">Total Detections</div>
                  <div className="text-base font-bold text-indigo-400 font-mono">{selectedTechnique.hits} hits</div>
                </div>
                <div className="bg-slate-950/60 p-3 rounded-xl border border-slate-800 text-center">
                  <div className="text-[10px] text-slate-400 uppercase font-mono">Severity</div>
                  <div className="text-base font-bold text-rose-400 font-mono">{selectedTechnique.severity}</div>
                </div>
                <div className="bg-slate-950/60 p-3 rounded-xl border border-slate-800 text-center">
                  <div className="text-[10px] text-slate-400 uppercase font-mono">Top Threat IP</div>
                  <div className="text-xs font-bold text-white font-mono mt-1 truncate">{selectedTechnique.topIp}</div>
                </div>
              </div>

              <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 font-mono text-xs text-slate-300">
                <div className="text-slate-500 text-[10px] mb-1">// SIEM Correlated Threat Log Snippet</div>
                <div className="text-emerald-400 text-[11px] truncate">
                  {"{ \"event\": \"MITRE_HIT\", \"technique\": \"" + selectedTechnique.id + "\", \"src_ip\": \"" + selectedTechnique.topIp + "\" }"}
                </div>
              </div>
            </div>

            <div className="flex justify-end pt-2 border-t border-slate-800">
              <button
                onClick={() => setSelectedTechnique(null)}
                className="bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold px-4 py-2 rounded-xl"
              >
                Close Investigator
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default MitreMatrix;
