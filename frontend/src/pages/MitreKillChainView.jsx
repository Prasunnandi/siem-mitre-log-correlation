import React, { useState } from 'react';
import { 
  Target, 
  ShieldAlert, 
  AlertTriangle, 
  CheckCircle2, 
  Terminal, 
  Lock, 
  Play, 
  Radio, 
  Activity, 
  Flame,
  ArrowRight,
  ShieldCheck
} from 'lucide-react';

export default function MitreKillChainView({ incidents, onContain }) {
  const [selectedIncident, setSelectedIncident] = useState(incidents[0] || null);

  const tactics = [
    { id: 'initial-access', name: 'Initial Access', technique: 'T1110.001', desc: 'Password Spraying', count: 1 },
    { id: 'execution', name: 'Execution', technique: 'T1059.001', desc: 'PowerShell -enc', count: 2 },
    { id: 'credential-access', name: 'Credential Access', technique: 'T1003.001', desc: 'LSASS Dump', count: 1, active: true },
    { id: 'lateral-movement', name: 'Lateral Movement', technique: 'T1078', desc: 'Valid Accounts', count: 1 },
    { id: 'defense-evasion', name: 'Defense Evasion', technique: 'T1562.001', desc: 'Disable CloudTrail', count: 1 },
    { id: 'exfiltration', name: 'Exfiltration', technique: 'T1048', desc: 'Alternative Protocol', count: 1 }
  ];

  return (
    <div className="space-y-6">
      {/* Top Banner KPI Summary */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Critical Correlated Incidents</span>
            <Flame className="w-4 h-4 text-rose-400" />
          </div>
          <div className="mt-2 flex items-baseline space-x-2">
            <span className="text-2xl font-bold text-rose-400 font-mono">2 Active</span>
            <span className="text-xs text-rose-500/80 font-medium">Domain & Cloud</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-400">
            Automated multi-stage kill chain match
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Active MITRE Techniques</span>
            <Target className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2 flex items-baseline space-x-2">
            <span className="text-2xl font-bold text-amber-400 font-mono">6 Techniques</span>
            <span className="text-xs text-amber-500/80 font-medium">Enterprise v14</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-400">
            Mapped from ECS normalized stream
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Mean Time To Detect (MTTD)</span>
            <Activity className="w-4 h-4 text-purple-400" />
          </div>
          <div className="mt-2 flex items-baseline space-x-2">
            <span className="text-2xl font-bold text-purple-400 font-mono">1.8s</span>
            <span className="text-xs text-emerald-400 font-medium">Sub-second Sigma</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-400">
            In-memory stream correlation window
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Automated Containment</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline space-x-2">
            <span className="text-2xl font-bold text-emerald-400 font-mono">Ready</span>
            <span className="text-xs text-slate-400">CrowdStrike & IAM API</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-400">
            One-click endpoint isolation playbooks
          </div>
        </div>
      </div>

      {/* MITRE ATT&CK Matrix Column Ribbon */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between border-b border-slate-800 pb-2">
          <span className="text-xs font-bold text-white flex items-center space-x-2">
            <Target className="w-4 h-4 text-amber-400" />
            <span>MITRE ATT&CK Enterprise Matrix Coverage (Live Hits)</span>
          </span>
          <span className="text-[11px] font-mono text-slate-400">Framework v14.1</span>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-6 gap-3 pt-1">
          {tactics.map((tactic) => (
            <div 
              key={tactic.id}
              className={`p-3 rounded-lg border text-xs space-y-1.5 transition ${
                tactic.active 
                  ? 'bg-rose-950/40 border-rose-500/80 shadow-md ring-1 ring-rose-500/40' 
                  : 'bg-slate-950/60 border-slate-800/80'
              }`}
            >
              <span className="text-[10px] text-slate-400 block font-semibold uppercase">{tactic.name}</span>
              <div className="font-mono font-bold text-amber-300">{tactic.technique}</div>
              <p className="text-[11px] text-slate-300 truncate">{tactic.desc}</p>
              <div className="pt-1 flex items-center justify-between text-[10px] text-slate-400">
                <span>{tactic.count} alerts</span>
                <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse"></span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Incidents & Kill Chain Timeline Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Correlated Incidents */}
        <div className="lg:col-span-5 space-y-3">
          <span className="text-xs font-bold text-slate-300 uppercase tracking-wider block">
            Correlated High-Fidelity Incidents ({incidents.length})
          </span>

          <div className="space-y-3">
            {incidents.map((inc) => {
              const isSelected = selectedIncident?.id === inc.id;
              const isContained = inc.status === 'CONTAINED';

              return (
                <div
                  key={inc.id}
                  onClick={() => setSelectedIncident(inc)}
                  className={`p-4 rounded-xl border cursor-pointer transition-all ${
                    isSelected
                      ? 'bg-slate-900 border-amber-500/80 shadow-md ring-1 ring-amber-500/40'
                      : 'bg-slate-900/60 border-slate-800 hover:bg-slate-900'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs mb-1.5">
                    <div className="flex items-center space-x-2">
                      <span className="font-mono text-amber-400 font-bold">{inc.id}</span>
                      <span className="text-slate-600">|</span>
                      <span className="font-mono text-slate-300 text-[11px]">{inc.leadTechnique}</span>
                    </div>

                    <span className={`text-[10px] font-semibold px-2 py-0.5 rounded-full ${
                      isContained 
                        ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                        : 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                    }`}>
                      {inc.status}
                    </span>
                  </div>

                  <h4 className="text-xs font-bold text-white leading-snug">{inc.title}</h4>
                  <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400 font-mono">
                    <span className="truncate max-w-[180px]">{inc.host}</span>
                    <span>Src: {inc.sourceIp}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right Column: Kill-Chain Timeline & Automated Containment */}
        <div className="lg:col-span-7 space-y-4">
          {selectedIncident ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-start justify-between border-b border-slate-800 pb-3">
                <div>
                  <div className="flex items-center space-x-2">
                    <span className="text-xs font-mono text-amber-400 bg-amber-950/60 border border-amber-800/60 px-2 py-0.5 rounded">
                      {selectedIncident.id}
                    </span>
                    <span className="text-xs text-slate-400 font-mono">Host: {selectedIncident.host}</span>
                  </div>
                  <h3 className="text-base font-bold text-white mt-1.5">{selectedIncident.title}</h3>
                </div>

                {selectedIncident.status !== 'CONTAINED' ? (
                  <button
                    onClick={() => onContain(selectedIncident.id)}
                    className="flex items-center space-x-1.5 px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold shadow-lg shadow-rose-600/20 transition"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    <span>Dispatch Containment</span>
                  </button>
                ) : (
                  <span className="flex items-center space-x-1 text-xs text-emerald-400 font-semibold px-3 py-1.5 rounded-lg bg-emerald-950/40 border border-emerald-800/60">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>Host Isolated</span>
                  </span>
                )}
              </div>

              {/* Multi-Stage Attack Kill Chain Timeline */}
              <div className="space-y-2">
                <span className="text-xs font-semibold text-slate-300 block">
                  Reconstructed Kill Chain Timeline (Sigma Rule Matches):
                </span>

                <div className="space-y-2.5 relative pl-4 border-l-2 border-slate-800">
                  {selectedIncident.timelineStages.map((stage, idx) => (
                    <div key={idx} className="relative group">
                      <div className="absolute -left-[21px] top-1.5 w-2.5 h-2.5 rounded-full bg-amber-500 border-2 border-slate-900"></div>
                      <div className="bg-slate-950/80 p-3 rounded-lg border border-slate-800 text-xs">
                        <div className="flex items-center justify-between text-slate-400 text-[11px] font-mono mb-1">
                          <span className="text-amber-400 font-semibold">{stage.tactic}</span>
                          <span>{stage.time} UTC</span>
                        </div>
                        <p className="text-slate-200 font-medium">{stage.event}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Automated Containment Playbook Action */}
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5">
                <span className="text-xs font-bold text-slate-300 flex items-center space-x-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                  <span>Configured Containment Playbook:</span>
                </span>
                <p className="text-xs text-emerald-300/90 font-mono leading-relaxed">
                  {selectedIncident.containmentAction}
                </p>
              </div>
            </div>
          ) : (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center text-slate-400 text-xs">
              Select an incident to view kill chain reconstruction.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
