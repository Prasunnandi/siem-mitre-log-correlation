/**
 * SIEM & MITRE ATT&CK Sliding Temporal Event Window Correlation Engine
 * Correlates high-throughput security event logs across sliding time windows
 * to detect complex multi-stage attack campaigns and brute-force anomalies.
 */

class SlidingTimeWindow {
  /**
   * @param {Object} options
   * @param {number} options.windowMs - Sliding window duration in milliseconds (default 5 min)
   * @param {number} options.maxEventsPerKey - Max events per entity key to prevent memory leaks (default 1000)
   */
  constructor(options = {}) {
    this.windowMs = options.windowMs || 5 * 60 * 1000; // 5 minutes default
    this.maxEventsPerKey = options.maxEventsPerKey || 1000;
    // Map of key -> array of sorted events: { timestampMs, data }
    this.windows = new Map();
    this.stats = {
      eventsProcessed: 0,
      eventsEvicted: 0,
      correlationsTriggered: 0
    };
  }

  /**
   * Normalizes event timestamp to epoch milliseconds
   * @param {string|number|Date} ts
   * @returns {number}
   */
  _toEpochMs(ts) {
    if (!ts) return Date.now();
    if (typeof ts === 'number') return ts > 1e12 ? ts : ts * 1000;
    const ms = new Date(ts).getTime();
    return isNaN(ms) ? Date.now() : ms;
  }

  /**
   * Ingests an event into the sliding window for a given tracking key
   * Automatically evicts stale events outside the temporal window
   * @param {string} key - e.g. source IP, user identity, host ID
   * @param {Object} event - The security event log
   * @returns {Array<Object>} Currently active events in the window
   */
  addEvent(key, event) {
    this.stats.eventsProcessed++;
    const timestampMs = this._toEpochMs(event['@timestamp'] || event.timestamp || event.time);
    const entry = { timestampMs, event };

    if (!this.windows.has(key)) {
      this.windows.set(key, []);
    }

    const bucket = this.windows.get(key);
    bucket.push(entry);

    // Sort by timestamp if out-of-order events arrive
    if (bucket.length > 1 && bucket[bucket.length - 1].timestampMs < bucket[bucket.length - 2].timestampMs) {
      bucket.sort((a, b) => a.timestampMs - b.timestampMs);
    }

    // Evict expired events older than window threshold relative to current event
    const cutoffMs = timestampMs - this.windowMs;
    let evictionIdx = 0;
    while (evictionIdx < bucket.length && bucket[evictionIdx].timestampMs < cutoffMs) {
      evictionIdx++;
    }

    if (evictionIdx > 0) {
      bucket.splice(0, evictionIdx);
      this.stats.eventsEvicted += evictionIdx;
    }

    // Enforce memory guardrail
    if (bucket.length > this.maxEventsPerKey) {
      const excess = bucket.length - this.maxEventsPerKey;
      bucket.splice(0, excess);
      this.stats.eventsEvicted += excess;
    }

    return bucket.map(e => e.event);
  }

  /**
   * Retrieves active window events for a key
   * @param {string} key
   * @param {number} [nowMs] Optional reference time to prune against
   * @returns {Array<Object>}
   */
  getEvents(key, nowMs) {
    const bucket = this.windows.get(key);
    if (!bucket) return [];

    if (nowMs) {
      const cutoff = nowMs - this.windowMs;
      return bucket.filter(e => e.timestampMs >= cutoff).map(e => e.event);
    }

    return bucket.map(e => e.event);
  }

  /**
   * Cleans up all keys whose windows are completely expired
   * @param {number} [currentTimeMs]
   */
  purgeStaleKeys(currentTimeMs = Date.now()) {
    const cutoff = currentTimeMs - this.windowMs;
    for (const [key, bucket] of this.windows.entries()) {
      if (bucket.length === 0 || bucket[bucket.length - 1].timestampMs < cutoff) {
        this.windows.delete(key);
      }
    }
  }

  /**
   * Clears all tracking state
   */
  reset() {
    this.windows.clear();
    this.stats = {
      eventsProcessed: 0,
      eventsEvicted: 0,
      correlationsTriggered: 0
    };
  }
}

class MultiStageAttackCorrelator {
  constructor(options = {}) {
    this.bruteForceWindowMs = options.bruteForceWindowMs || 5 * 60 * 1000; // 5 min
    this.attackChainWindowMs = options.attackChainWindowMs || 15 * 60 * 1000; // 15 min
    this.bruteForceThreshold = options.bruteForceThreshold || 5;

    this.authFailureWindow = new SlidingTimeWindow({
      windowMs: this.bruteForceWindowMs,
      maxEventsPerKey: 500
    });

    this.stageChainWindow = new SlidingTimeWindow({
      windowMs: this.attackChainWindowMs,
      maxEventsPerKey: 500
    });

    this.alerts = [];
  }

  /**
   * Maps an event action or category to a standardized MITRE ATT&CK tactic stage
   * @param {Object} event
   * @returns {string|null} 'INITIAL_ACCESS' | 'CREDENTIAL_ACCESS' | 'PRIVILEGE_ESCALATION' | 'LATERAL_MOVEMENT' | 'EXFILTRATION'
   */
  mapMitreStage(event) {
    const tactic = (event.mitre_tactic || event.tactic || '').toUpperCase();
    const technique = (event.mitre_technique || event.technique || '').toUpperCase();
    const action = (event.action || event.event_action || '').toLowerCase();

    if (tactic.includes('CREDENTIAL') || technique.startsWith('T1110') || action.includes('logon_fail') || action.includes('auth_fail')) {
      return 'CREDENTIAL_ACCESS';
    }
    if (tactic.includes('INITIAL') || technique.startsWith('T1190') || technique.startsWith('T1133')) {
      return 'INITIAL_ACCESS';
    }
    if (tactic.includes('PRIVILEGE') || technique.startsWith('T1548') || technique.startsWith('T1068') || action.includes('sudo') || action.includes('privilege')) {
      return 'PRIVILEGE_ESCALATION';
    }
    if (tactic.includes('LATERAL') || technique.startsWith('T1021') || technique.startsWith('T1071') || action.includes('ssh_inbound') || action.includes('smb')) {
      return 'LATERAL_MOVEMENT';
    }
    if (tactic.includes('EXFILTRATION') || technique.startsWith('T1041') || technique.startsWith('T1048') || action.includes('data_egress')) {
      return 'EXFILTRATION';
    }
    return null;
  }

  /**
   * Ingests a single event and checks for correlated security incidents
   * @param {Object} event
   * @returns {Array<Object>} Generated alerts if any
   */
  ingest(event) {
    const generatedAlerts = [];
    const sourceIp = event.source_ip || event.client_ip || event.ip || 'unknown_ip';
    const user = event.user_name || event.target_user || event.user || 'unknown_user';
    const action = (event.action || event.event_action || '').toLowerCase();
    const status = (event.status || event.outcome || '').toLowerCase();

    // 1. Check for Brute Force (T1110)
    const isAuthFailure = status === 'failure' || status === 'denied' || action.includes('fail') || action.includes('deny');
    if (isAuthFailure) {
      const key = `${sourceIp}->${user}`;
      const recentFailures = this.authFailureWindow.addEvent(key, event);

      if (recentFailures.length >= this.bruteForceThreshold) {
        // Trigger alert only when crossing threshold or on multiples
        if (recentFailures.length === this.bruteForceThreshold || recentFailures.length % 5 === 0) {
          const alert = {
            id: `alert-bf-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
            title: `Brute-Force Authentication Attempt Detected (${sourceIp})`,
            severity: 'HIGH',
            mitreTactic: 'TA0006 - Credential Access',
            mitreTechnique: 'T1110.001 - Password Guessing',
            entityKey: key,
            sourceIp,
            targetUser: user,
            failureCount: recentFailures.length,
            timeWindowMinutes: Math.round(this.bruteForceWindowMs / 60000),
            firstSeen: recentFailures[0]['@timestamp'] || recentFailures[0].timestamp,
            lastSeen: event['@timestamp'] || event.timestamp,
            evidenceEvents: recentFailures.slice(-5)
          };
          this.alerts.push(alert);
          generatedAlerts.push(alert);
        }
      }
    }

    // 2. Check for Multi-Stage Kill Chain Progression
    const stage = this.mapMitreStage(event);
    if (stage) {
      const chainKey = sourceIp !== 'unknown_ip' ? sourceIp : user;
      const enrichedEvent = { ...event, _detectedStage: stage };
      const chainEvents = this.stageChainWindow.addEvent(chainKey, enrichedEvent);

      // Collect distinct stages observed within the temporal window
      const observedStages = new Set(chainEvents.map(e => e._detectedStage));

      // Multi-stage pattern: Credential Access followed by Privilege Escalation or Lateral Movement
      if (observedStages.has('CREDENTIAL_ACCESS') && (observedStages.has('PRIVILEGE_ESCALATION') || observedStages.has('LATERAL_MOVEMENT'))) {
        const hasCriticalExfil = observedStages.has('EXFILTRATION');
        const severity = hasCriticalExfil ? 'CRITICAL' : 'HIGH';

        // Check if we already alerted on this exact stage combo recently for this entity
        const alreadyAlerted = this.alerts.some(a => 
          a.entityKey === chainKey && 
          a.type === 'MULTI_STAGE_ATTACK_CHAIN' &&
          (Date.now() - new Date(a.lastSeen).getTime() < 60000)
        );

        if (!alreadyAlerted) {
          const alert = {
            id: `alert-chain-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
            type: 'MULTI_STAGE_ATTACK_CHAIN',
            title: `Multi-Stage Attack Campaign Progression Detected (${chainKey})`,
            severity,
            mitreTactic: Array.from(observedStages).join(' -> '),
            mitreTechnique: 'T1078, T1110 -> T1548 / T1021',
            entityKey: chainKey,
            distinctStages: Array.from(observedStages),
            eventCount: chainEvents.length,
            timeWindowMinutes: Math.round(this.attackChainWindowMs / 60000),
            firstSeen: chainEvents[0]['@timestamp'] || chainEvents[0].timestamp,
            lastSeen: event['@timestamp'] || event.timestamp,
            evidenceEvents: chainEvents.slice(-6)
          };
          this.alerts.push(alert);
          generatedAlerts.push(alert);
        }
      }
    }

    return generatedAlerts;
  }

  /**
   * Processes a batch of events in chronological sequence
   * @param {Array<Object>} events
   * @returns {Object} Correlation summary and alerts
   */
  correlateBatch(events = []) {
    // Sort chronologically
    const sorted = [...events].sort((a, b) => {
      const tA = new Date(a['@timestamp'] || a.timestamp || 0).getTime();
      const tB = new Date(b['@timestamp'] || b.timestamp || 0).getTime();
      return tA - tB;
    });

    const newAlerts = [];
    for (const evt of sorted) {
      const res = this.ingest(evt);
      if (res && res.length > 0) {
        newAlerts.push(...res);
      }
    }

    return {
      totalEventsProcessed: sorted.length,
      alertsCount: newAlerts.length,
      alerts: newAlerts,
      slidingWindowsStats: {
        authFailureWindow: this.authFailureWindow.stats,
        stageChainWindow: this.stageChainWindow.stats
      }
    };
  }

  /**
   * Retrieves all accumulated alerts
   */
  getAlerts() {
    return this.alerts;
  }
}

// CommonJS & ESM compatibility exports
const defaultCorrelator = new MultiStageAttackCorrelator();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    SlidingTimeWindow,
    MultiStageAttackCorrelator,
    defaultCorrelator,
    correlateBatch: (events) => defaultCorrelator.correlateBatch(events)
  };
}

export {
  SlidingTimeWindow,
  MultiStageAttackCorrelator,
  defaultCorrelator
};

export default MultiStageAttackCorrelator;
