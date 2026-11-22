import express from 'express';
import cors from 'cors';
import { sigmaRules, threatIncidents, ecsLogs } from './data.js';

const app = express();
const PORT = process.env.PORT || 8000;

app.use(cors());
app.use(express.json());

let logs = [...ecsLogs];
let incidents = [...threatIncidents];

app.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'siem-mitre-log-correlation', timestamp: new Date().toISOString() });
});

app.get('/api/rules', (req, res) => {
  res.json({
    rules: sigmaRules,
    totalRules: sigmaRules.length,
    activeRules: sigmaRules.filter(r => r.status === 'TRIGGERED').length
  });
});

app.get('/api/incidents', (req, res) => {
  res.json({
    incidents,
    summary: {
      open: incidents.filter(i => i.status !== 'CONTAINED').length,
      contained: incidents.filter(i => i.status === 'CONTAINED').length,
      critical: incidents.filter(i => i.severity === 'CRITICAL').length
    }
  });
});

app.post('/api/incidents/:id/contain', (req, res) => {
  const { id } = req.params;
  const inc = incidents.find(i => i.id === id);
  if (!inc) return res.status(404).json({ error: 'Incident not found' });

  inc.status = 'CONTAINED';
  res.json({
    message: `Containment playbook dispatched successfully for ${id}`,
    incident: inc
  });
});

app.get('/api/logs', (req, res) => {
  res.json({
    logs,
    totalLogs: logs.length
  });
});

app.listen(PORT, () => {
  console.log(`SIEM & MITRE Log Correlation Server running on port ${PORT}`);
});
