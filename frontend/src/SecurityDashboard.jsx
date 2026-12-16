import React from 'react';
import { Icon } from './Icon';

export function computeSecurityScore(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (f.severity in counts) counts[f.severity] += 1;
  }
  const penalty = counts.critical * 25 + counts.high * 15 + counts.medium * 8 + counts.low * 3;
  return {
    score: Math.max(0, 100 - penalty),
    counts,
    penalty,
  };
}

export function SecurityDashboard({ analysis, mode }) {
  const findings = analysis?.result?.findings ?? [];
  const { score, counts } = computeSecurityScore(findings);
  const financialCount = findings.filter((f) => f.id.startsWith('FIN-')).length;
  const repairableCount = findings.filter((f) => f.repairable).length;
  const repairedCount = analysis?.repair?.repair_count ?? 0;

  return (
    <section className="security-dashboard" aria-labelledby="dashboard-heading">
      <div className="dashboard-header">
        <div>
          <h3 id="dashboard-heading">Security Dashboard</h3>
          <p className="dashboard-sub">
            {mode === 'fintech' ? 'FinTech & Banking Security Analysis' : 'General Python Security Analysis'}
            {' · '}
            {findings.length === 0
              ? 'No flagged AST patterns in this scan.'
              : `${findings.length} ${findings.length === 1 ? 'finding' : 'findings'} detected (${financialCount} financial domain)`}
          </p>
        </div>
        <div className="posture-badge" title="Formula: max(0, 100 - (25*Critical + 15*High + 8*Medium + 3*Low))">
          <span className="posture-label">AST Posture Score</span>
          <strong>{score}/100</strong>
        </div>
      </div>

      <div className="dashboard-grid">
        <div className="dash-card">
          <span>Total Findings</span>
          <strong>{findings.length}</strong>
        </div>
        <div className="dash-card dash-critical">
          <span>Critical</span>
          <strong>{counts.critical}</strong>
        </div>
        <div className="dash-card dash-high">
          <span>High</span>
          <strong>{counts.high}</strong>
        </div>
        <div className="dash-card dash-medium">
          <span>Medium / Low</span>
          <strong>{counts.medium + counts.low}</strong>
        </div>
        <div className="dash-card dash-fintech">
          <span>Financial Rules</span>
          <strong>{financialCount}</strong>
        </div>
        <div className="dash-card dash-repairable">
          <span>Auto-Repairable</span>
          <strong>{repairableCount}</strong>
        </div>
        <div className="dash-card dash-repaired">
          <span>Repaired & Verified</span>
          <strong>{repairedCount}</strong>
        </div>
      </div>

      <p className="dashboard-disclaimer">
        <Icon name="shield" size={14} />
        <span>
          Score formula: <code>max(0, 100 - (25*Critical + 15*High + 8*Medium + 3*Low))</code>.
          Static AST analysis cannot detect all business-logic flaws and does not certify regulatory or PCI DSS compliance.
        </span>
      </p>
    </section>
  );
}
