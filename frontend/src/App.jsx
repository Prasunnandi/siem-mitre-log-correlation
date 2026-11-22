import React, { useState } from 'react';
import Sidebar from './components/Sidebar';
import Navbar from './components/Navbar';
import MitreKillChainView from './pages/MitreKillChainView';
import SigmaRulesView from './pages/SigmaRulesView';
import EcsLogStreamView from './pages/EcsLogStreamView';

const INITIAL_RULES = [
  {
    id: "SIGMA-SEC-01",
    title: "LSASS Process Memory Dump",
    mitreTechnique: "T1003.001",
    tactic: "Credential Access",
    severity: "CRITICAL",
    author: "ThreatHunting Team",
    detection: "CommandLine contains 'procdump -ma lsass.exe' or 'rundll32.exe comsvcs.dll MiniDump'",
    status: "TRIGGERED",
    matchesCount: 14
  },
  {
    id: "SIGMA-SEC-02",
    title: "Suspicious PowerShell EncodedCommand Execution",
    mitreTechnique: "T1059.001",
    tactic: "Execution",
    severity: "CRITICAL",
    author: "Florian Roth",
    detection: "ProcessName = 'powershell.exe' and CommandLine contains '-enc' or '-EncodedCommand'",
    status: "TRIGGERED",
    matchesCount: 28
  },
  {
    id: "SIGMA-SEC-03",
    title: "SSH Brute Force Velocity Exceeded",
    mitreTechnique: "T1110.001",
    tactic: "Initial Access",
    severity: "HIGH",
    author: "SOC Analytics",
    detection: "Count(Failed_Password) > 50 in 60s grouped by source.ip",
    status: "ACTIVE",
    matchesCount: 65
  },
  {
    id: "SIGMA-SEC-04",
    title: "CloudTrail Logging Stop Request Detected",
    mitreTechnique: "T1562.001",
    tactic: "Defense Evasion",
    severity: "CRITICAL",
    author: "Cloud SecOps",
    detection: "eventName in ('StopLogging', 'DeleteTrail', 'UpdateTrail')",
    status: "TRIGGERED",
    matchesCount: 3
  },
  {
    id: "SIGMA-SEC-05",
    title: "DNS Tunneling Payload Query Anomaly",
    mitreTechnique: "T1071.004",
    tactic: "Command and Control",
    severity: "HIGH",
    author: "Network Defense",
    detection: "QueryLength > 180 and QueryEntropy > 4.2",
    status: "TRIGGERED",
    matchesCount: 8
  }
];

const INITIAL_INCIDENTS = [
  {
    id: "INC-2026-901",
    title: "Enterprise Domain Controller Compromise & Memory Dump",
    severity: "CRITICAL",
    status: "CONTAINED",
    leadTechnique: "T1003.001",
    host: "dc-prod-01.corp",
    sourceIp: "198.51.100.74",
    analyst: "ThreatOps Auto-Responder",
    timelineStages: [
      { time: "14:02:11", tactic: "Credential Access", event: "LSASS procdump execution against PID 640" },
      { time: "14:03:45", tactic: "Execution", event: "PowerShell encoded scriptlet downloaded from C2" },
      { time: "14:04:10", tactic: "Lateral Movement", event: "SMB PsExec connection dispatched to 10.0.1.25" }
    ],
    containmentAction: "Host isolated via CrowdStrike API & Kerberos TGT tickets revoked"
  },
  {
    id: "INC-2026-902",
    title: "AWS CloudTrail Tampering & Tor Console Login",
    severity: "CRITICAL",
    status: "INVESTIGATING",
    leadTechnique: "T1562.001",
    host: "aws-prod-account (129840192841)",
    sourceIp: "185.220.101.5",
    analyst: "Cloud SOC L2",
    timelineStages: [
      { time: "14:08:12", tactic: "Initial Access", event: "Root console login without MFA from Tor node" },
      { time: "14:18:55", tactic: "Defense Evasion", event: "StopLogging API invoked on security-audit-trail" }
    ],
    containmentAction: "IAM session revoked & temporary DenyAll policy attached"
  }
];

const INITIAL_LOGS = [
  {
    timestamp: "2026-11-22T14:02:11Z",
    eventId: "EVT-90401",
    source: "win_event_security",
    host: "dc-prod-01.corp",
    srcIp: "198.51.100.74",
    destIp: "10.0.1.10",
    user: "administrator",
    tactic: "Credential Access",
    technique: "T1003.001",
    rule: "LSASS Process Memory Dump via Procdump",
    severity: "CRITICAL",
    incidentScore: 98
  },
  {
    timestamp: "2026-11-22T14:03:45Z",
    eventId: "EVT-90402",
    source: "win_event_security",
    host: "dc-prod-01.corp",
    srcIp: "10.0.1.10",
    destIp: "10.0.1.25",
    user: "SYSTEM",
    tactic: "Execution",
    technique: "T1059.001",
    rule: "Suspicious PowerShell EncodedCommand Argument",
    severity: "CRITICAL",
    incidentScore: 94
  },
  {
    timestamp: "2026-11-22T14:05:20Z",
    eventId: "EVT-90403",
    source: "linux_auth",
    host: "bastion-linux-01",
    srcIp: "203.0.113.19",
    destIp: "10.0.2.15",
    user: "root",
    tactic: "Initial Access",
    technique: "T1110.001",
    rule: "SSH Password Spraying Velocity Exceeded",
    severity: "HIGH",
    incidentScore: 88
  },
  {
    timestamp: "2026-11-22T14:08:12Z",
    eventId: "EVT-90404",
    source: "aws_cloudtrail",
    host: "aws-prod-account",
    srcIp: "185.220.101.5",
    destIp: "129840192841",
    user: "svc-deployer",
    tactic: "Lateral Movement",
    technique: "T1078",
    rule: "CloudTrail Console Login Without MFA From Tor Exit Node",
    severity: "CRITICAL",
    incidentScore: 96
  },
  {
    timestamp: "2026-11-22T14:10:33Z",
    eventId: "EVT-90405",
    source: "zeek_dns",
    host: "fw-edge-01",
    srcIp: "10.0.3.50",
    destIp: "198.51.100.200",
    user: "web-user",
    tactic: "Command and Control",
    technique: "T1071.004",
    rule: "DNS Tunneling Query Length and Frequency Anomaly",
    severity: "HIGH",
    incidentScore: 85
  },
  {
    timestamp: "2026-11-22T14:12:05Z",
    eventId: "EVT-90406",
    source: "suricata_ids",
    host: "ips-sensor-dmz",
    srcIp: "10.0.1.25",
    destIp: "45.33.32.156",
    user: "achowdhury",
    tactic: "Exfiltration",
    technique: "T1048",
    rule: "Unusual Outbound Data Exfiltration over Alternative Port 8443",
    severity: "CRITICAL",
    incidentScore: 92
  }
];

export default function App() {
  const [activeTab, setActiveTab] = useState('killchain');
  const [rules, setRules] = useState(INITIAL_RULES);
  const [incidents, setIncidents] = useState(INITIAL_INCIDENTS);
  const [logs, setLogs] = useState(INITIAL_LOGS);
  const [loading, setLoading] = useState(false);

  const handleRefresh = () => {
    setLoading(true);
    setTimeout(() => {
      setLoading(false);
    }, 500);
  };

  const handleContain = (id) => {
    setIncidents(prev => prev.map(i => {
      if (i.id === id) {
        return { ...i, status: 'CONTAINED' };
      }
      return i;
    }));
  };

  const stats = {
    openIncidents: incidents.filter(i => i.status !== 'CONTAINED').length,
    contained: incidents.filter(i => i.status === 'CONTAINED').length,
    sigmaTriggers: rules.reduce((acc, r) => acc + r.matchesCount, 0)
  };

  return (
    <div className="flex h-screen bg-slate-950 text-slate-100 overflow-hidden font-sans">
      <Sidebar activeTab={activeTab} setActiveTab={setActiveTab} />
      
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <Navbar 
          onRefresh={handleRefresh} 
          loading={loading} 
          stats={stats} 
        />

        <main className="flex-1 overflow-y-auto p-6">
          {activeTab === 'killchain' && (
            <MitreKillChainView 
              incidents={incidents} 
              onContain={handleContain} 
            />
          )}
          {activeTab === 'rules' && (
            <SigmaRulesView rules={rules} />
          )}
          {activeTab === 'logs' && (
            <EcsLogStreamView logs={logs} />
          )}
        </main>
      </div>
    </div>
  );
}
