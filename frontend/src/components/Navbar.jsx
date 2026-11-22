import React from 'react';
import { 
  Target, 
  RefreshCw, 
  AlertTriangle, 
  CheckCircle, 
  Activity,
  Terminal,
  ShieldCheck
} from 'lucide-react';

export default function Navbar({ onRefresh, loading, stats }) {
  return (
    <header className="h-16 bg-slate-900 border-b border-slate-800 px-6 flex items-center justify-between shrink-0">
      <div className="flex items-center space-x-6">
        <div className="flex items-center space-x-2 text-xs text-slate-400">
          <Target className="w-3.5 h-3.5 text-amber-400" />
          <span className="text-slate-300 font-mono">SOC Cluster: eu-central-siem-01</span>
          <span className="text-slate-600">|</span>
          <span className="text-emerald-400 flex items-center space-x-1">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
            <span>Sigma Stream Active</span>
          </span>
        </div>
      </div>

      <div className="flex items-center space-x-4">
        {stats && (
          <div className="hidden lg:flex items-center space-x-4 px-3 py-1.5 rounded-lg bg-slate-950/60 border border-slate-800 text-xs">
            <div className="flex items-center space-x-1.5 text-slate-300">
              <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
              <span>Active Incidents:</span>
              <span className="font-semibold text-rose-400">{stats.openIncidents}</span>
            </div>
            <div className="w-px h-3 bg-slate-700" />
            <div className="flex items-center space-x-1.5 text-slate-300">
              <ShieldCheck className="w-3.5 h-3.5 text-amber-400" />
              <span>Sigma Triggers:</span>
              <span className="font-semibold text-amber-400">{stats.sigmaTriggers}</span>
            </div>
            <div className="w-px h-3 bg-slate-700" />
            <div className="flex items-center space-x-1.5 text-slate-300">
              <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
              <span>Contained:</span>
              <span className="font-semibold text-emerald-400">{stats.contained}</span>
            </div>
          </div>
        )}

        <button
          onClick={onRefresh}
          disabled={loading}
          className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-amber-400' : ''}`} />
          <span>Sync Feed</span>
        </button>

        <div className="w-8 h-8 rounded-full bg-gradient-to-tr from-amber-600 to-rose-600 flex items-center justify-center text-white font-bold text-xs ring-2 ring-amber-500/30">
          SOC
        </div>
      </div>
    </header>
  );
}
