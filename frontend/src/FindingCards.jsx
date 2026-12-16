import React, { useState } from 'react';
import { DnaButton } from './DnaButton';
import { Icon } from './Icon';
import { FindingLesson } from './FindingLesson';
import { RepairPreview } from './RepairPreview';

export function Severity({ value }) {
  return <span className={`severity severity-${value}`}>{value}</span>;
}

export function FixExample({ example }) {
  const [status, setStatus] = useState('');
  async function copy() {
    try {
      await navigator.clipboard.writeText(example);
      setStatus('Copied');
    } catch {
      setStatus('Select the code to copy it');
    }
  }

  return (
    <div className="fix-example">
      <div><span>Safer pattern</span><DnaButton className="copy-button" onClick={copy}>Copy code</DnaButton></div>
      <pre><code>{example}</code></pre>
      {status && <p className="copy-status" role="status">{status}</p>}
    </div>
  );
}

function FindingCard({ finding, stale, jumpToLine, source, applyPatch, mode }) {
  const isBusinessLogic = finding.detection_type === 'potential_business_logic';
  return (
    <details className="finding-card">
      <summary>
        <span className="finding-label">
          <strong>{finding.title}</strong>
          <small>
            {finding.id} · {finding.category || 'General'} · Line {finding.line}, column {finding.column}
          </small>
        </span>
        <span className={`detection-pill ${isBusinessLogic ? 'pill-logic' : 'pill-confirmed'}`}>
          {isBusinessLogic ? 'Manual Logic Review' : 'Confirmed Pattern'}
        </span>
        <Severity value={finding.severity} />
        <Icon name="chevron" size={15} />
      </summary>
      <div className="finding-detail">
        <div className="finding-call">
          <code>{finding.call}</code>
          <DnaButton className="line-link" disabled={stale} onClick={() => jumpToLine(finding)}>
            Highlight source
          </DnaButton>
        </div>
        {finding.standards?.length > 0 && (
          <div className="standards-row">
            {finding.standards.map((std) => <span className="std-chip" key={std}>{std}</span>)}
          </div>
        )}
        <h3>Explanation</h3>
        <p>{finding.risk}</p>
        {finding.financial_impact && (
          <>
            <h3>Potential Financial Impact</h3>
            <p className="financial-impact-text">{finding.financial_impact}</p>
          </>
        )}
        <FindingLesson finding={finding} />
        <h3>Recommended Solution</h3>
        <p>{finding.fix}</p>
        {finding.repairable
          ? <>
            {finding.repair_mode === 'guided' && <p className="manual-review">Guided preview · verify behavior & precision before applying</p>}
            <RepairPreview {...{ finding, source, stale, applyPatch, mode }} />
          </>
          : <p className="manual-review">Manual review required (not auto-rewritten)</p>}
        <FixExample example={finding.example} />
      </div>
    </details>
  );
}

export function FindingCards({ findings, stale, jumpToLine, source, applyPatch, mode }) {
  const [filter, setFilter] = useState('all');
  const visible = findings.filter((finding) => filter === 'all' || finding.severity === filter);

  if (!findings.length) return (
    <div className="findings-empty">
      <Icon name="check" />
      <div><strong>No patterns flagged</strong><p>The AST scanner found no matching patterns in this source. Static analysis does not guarantee complete financial security.</p></div>
    </div>
  );

  return (
    <div className="findings">
      <div className="filter-bar">
        <span>{visible.length} of {findings.length} shown</span>
        <label className="example-select">
          <select aria-label="Filter by severity" value={filter} onChange={(event) => setFilter(event.target.value)}>
            <option value="all">All severities</option>
            <option value="critical">Critical severity</option>
            <option value="high">High severity</option>
            <option value="medium">Medium severity</option>
            <option value="low">Low severity</option>
          </select>
          <Icon name="chevron" size={15} />
        </label>
      </div>
      {visible.map((finding) => (
        <FindingCard key={`${finding.id}-${finding.line}-${finding.column}`} {...{ finding, stale, jumpToLine, source, applyPatch, mode }} />
      ))}
      {!visible.length && <p className="notice">No findings at this severity.</p>}
    </div>
  );
}
