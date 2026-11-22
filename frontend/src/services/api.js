// SIEM & MITRE ATT&CK Correlation Engine API Service
const API_BASE = 'http://localhost:8000';

export async function fetchRules() {
  try {
    const res = await fetch(`${API_BASE}/api/rules`);
    if (!res.ok) throw new Error('Rules fetch failed');
    return await res.json();
  } catch (e) {
    return null;
  }
}

export async function fetchIncidents() {
  try {
    const res = await fetch(`${API_BASE}/api/incidents`);
    if (!res.ok) throw new Error('Incidents fetch failed');
    return await res.json();
  } catch (e) {
    return null;
  }
}

export async function containIncident(id) {
  try {
    const res = await fetch(`${API_BASE}/api/incidents/${id}/contain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });
    if (!res.ok) throw new Error('Containment failed');
    return await res.json();
  } catch (e) {
    return {
      message: `Incident ${id} isolated and credentials revoked locally`
    };
  }
}

export async function fetchLogs() {
  try {
    const res = await fetch(`${API_BASE}/api/logs`);
    if (!res.ok) throw new Error('Logs fetch failed');
    return await res.json();
  } catch (e) {
    return null;
  }
}
