import React, { useState } from 'react';
import { 
  ShieldAlert, 
  FileCode, 
  Copy, 
  Check, 
  Terminal, 
  Play, 
  Flame, 
  Search,
  CheckCircle2,
  Filter
} from 'lucide-react';

export default function SigmaRulesView({ rules }) {
  const [selectedRule, setSelectedRule] = useState(rules[0] || null);
  const [copied, setCopied] = useState(false);
  const [search, setSearch] = useState('');

  const filtered = rules.filter(r => 
    r.title.toLowerCase().includes(search.toLowerCase()) ||
    r.mitreTechnique.toLowerCase().includes(search.toLowerCase()) ||
    r.tactic.toLowerCase().includes(search.toLowerCase())
  );

  const handleCopy = (text) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getRuleYaml = (rule) => {
    return `title: ${rule.title}
id: ${rule.id}
status: production
description: Detects ${rule.title} across endpoint and cloud telemetry
author: ${rule.author}
date: 2026/11/22
tags:
    - attack.${rule.tactic.toLowerCase().replace(/\\s+/g, '_')}
    - attack.${rule.mitreTechnique.toLowerCase()}
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ${rule.detection}
    condition: selection
level: ${rule.severity.toLowerCase()}
`;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center space-x-2">
            <ShieldAlert className="w-5 h-5 text-amber-400" />
            <span>Sigma Detection Rules Engine</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Vendor-agnostic Sigma detection signatures mapped to the MITRE ATT&CK framework.
          </p>
        </div>

        <div className="flex items-center space-x-3 text-xs">
          <input
            type="text"
            placeholder="Search rules, tactics, IDs..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="bg-slate-900 border border-slate-800 text-slate-200 px-3 py-1.5 rounded-lg w-56 focus:outline-none focus:border-amber-500"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Rules List */}
        <div className="lg:col-span-5 space-y-3 max-h-[600px] overflow-y-auto pr-1">
          {filtered.map((rule) => {
            const isSelected = selectedRule?.id === rule.id;
            const isCritical = rule.severity === 'CRITICAL';

            return (
              <div
                key={rule.id}
                onClick={() => setSelectedRule(rule)}
                className={`p-4 rounded-xl border cursor-pointer transition-all ${
                  isSelected
                    ? 'bg-slate-900 border-amber-500/80 shadow-md ring-1 ring-amber-500/40'
                    : 'bg-slate-900/60 border-slate-800 hover:bg-slate-900'
                }`}
              >
                <div className="flex items-center justify-between text-xs mb-2">
                  <div className="flex items-center space-x-2">
                    <span className="font-mono text-amber-400 font-bold">{rule.id}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      isCritical ? 'bg-rose-500/20 text-rose-300' : 'bg-amber-500/20 text-amber-300'
                    }`}>
                      {rule.severity}
                    </span>
                  </div>

                  <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-800 text-slate-300">
                    {rule.matchesCount} hits (24h)
                  </span>
                </div>

                <h4 className="text-xs font-bold text-white leading-snug">{rule.title}</h4>
                
                <div className="mt-2.5 pt-2 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400 font-mono">
                  <span>{rule.mitreTechnique}</span>
                  <span className="text-amber-400/90">{rule.tactic}</span>
                </div>
              </div>
            );
          })}
        </div>

        {/* Sigma YAML Inspector */}
        <div className="lg:col-span-7 space-y-4">
          {selectedRule ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-start justify-between border-b border-slate-800 pb-3">
                <div>
                  <div className="flex items-center space-x-2 text-xs">
                    <span className="font-mono text-amber-400 bg-amber-950/60 border border-amber-800/60 px-2 py-0.5 rounded">
                      {selectedRule.id}
                    </span>
                    <span className="text-slate-400 font-mono">{selectedRule.mitreTechnique}</span>
                    <span className="text-slate-400">Author: {selectedRule.author}</span>
                  </div>
                  <h3 className="text-base font-bold text-white mt-1.5">{selectedRule.title}</h3>
                </div>

                <button
                  onClick={() => handleCopy(getRuleYaml(selectedRule))}
                  className="flex items-center space-x-1 text-xs text-amber-400 hover:text-amber-300 font-medium px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy Sigma YAML'}</span>
                </button>
              </div>

              {/* YAML Code Box */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 font-mono text-xs overflow-x-auto text-amber-300/90">
                <pre className="whitespace-pre-wrap leading-relaxed">
                  {getRuleYaml(selectedRule)}
                </pre>
              </div>

              <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 text-[11px] text-slate-400 space-y-1">
                <span className="font-semibold text-slate-300 block">Stream Evaluation Engine:</span>
                <p>
                  This rule evaluates against incoming normalized <strong>Elastic Common Schema (ECS)</strong> events in memory. Triggers generate correlation alerts linked to attack timelines.
                </p>
              </div>
            </div>
          ) : (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center text-slate-400 text-xs">
              Select a Sigma rule from the list to inspect signature YAML.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
