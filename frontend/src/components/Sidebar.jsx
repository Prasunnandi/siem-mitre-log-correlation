import React from 'react';
import { 
  ShieldAlert, 
  Activity, 
  Terminal, 
  Layers, 
  Lock, 
  Flame, 
  Radio, 
  ExternalLink,
  Target
} from 'lucide-react';

export default function Sidebar({ activeTab, setActiveTab }) {
  const menuItems = [
    { id: 'killchain', label: 'MITRE ATT&CK Matrix', icon: Target, badge: 'Enterprise v14' },
    { id: 'rules', label: 'Sigma Correlation Rules', icon: ShieldAlert, badge: '5 Rules' },
    { id: 'logs', label: 'ECS Log Stream Explorer', icon: Terminal, badge: 'Live Normalization' },
  ];

  return (
    <aside className="w-64 bg-slate-900 border-r border-slate-800 flex flex-col justify-between shrink-0">
      <div>
        <div className="p-6 border-b border-slate-800 flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-amber-500 to-rose-600 flex items-center justify-center text-white shadow-lg shadow-amber-500/20">
            <Target className="w-5 h-5" />
          </div>
          <div>
            <h1 className="font-bold text-slate-100 text-sm tracking-wide">ThreatGraph</h1>
            <p className="text-xs text-amber-400 font-medium">SIEM & MITRE Engine</p>
          </div>
        </div>

        <nav className="p-4 space-y-1.5">
          <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider px-3 mb-2">
            SOC Operations
          </div>
          {menuItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-lg text-xs font-medium transition-all ${
                  isActive
                    ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <div className="flex items-center space-x-2.5">
                  <Icon className={`w-4 h-4 ${isActive ? 'text-amber-400' : 'text-slate-400'}`} />
                  <span>{item.label}</span>
                </div>
                {item.badge && (
                  <span className={`text-[10px] px-2 py-0.5 rounded-full ${
                    isActive ? 'bg-amber-500/20 text-amber-300' : 'bg-slate-800 text-slate-400'
                  }`}>
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 mx-3 mt-4 rounded-xl bg-slate-950/70 border border-slate-800/80 text-xs">
          <div className="flex items-center justify-between text-slate-300 mb-2 font-medium">
            <span className="flex items-center space-x-1.5">
              <Radio className="w-3.5 h-3.5 text-amber-400" />
              <span>Real-Time Ingestion</span>
            </span>
            <span className="text-emerald-400 text-[10px] font-semibold">12,400 EPS</span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed">
            Multi-source normalization pipeline running across Windows Event Logs, Linux syslog, and AWS CloudTrail.
          </p>
        </div>
      </div>

      <div className="p-4 border-t border-slate-800 text-xs text-slate-400 flex items-center justify-between">
        <div>
          <p className="text-slate-300 font-semibold text-[11px]">Elastic Common Schema</p>
          <p className="text-[10px] text-slate-400">ECS v8.11 Spec</p>
        </div>
        <a 
          href="https://github.com/Prasunnandi/siem-mitre-log-correlation" 
          target="_blank" 
          rel="noreferrer" 
          className="text-amber-400 hover:text-amber-300 p-1.5 hover:bg-slate-800 rounded"
        >
          <ExternalLink className="w-4 h-4" />
        </a>
      </div>
    </aside>
  );
}
