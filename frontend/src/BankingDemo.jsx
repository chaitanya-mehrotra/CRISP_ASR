import React from 'react';
import { DnaButton } from './DnaButton';
import { Icon } from './Icon';
import { bankingExamples } from './bankingExamples';

export function BankingDemo({ onLoadDemo, busy }) {
  return (
    <>
      <div className="page-heading">
        <div>
          <h1>Interactive Banking Security Demo</h1>
          <p>
            Select a synthetic Python banking or FinTech module to load into the workspace, run AST-based security analysis,
            preview deterministic repairs, verify changes, and export a Financial Security Report.
          </p>
        </div>
      </div>
      <div className="notice">
        <Icon name="shield" size={16} /> All examples use synthetic, non-production code and data. No external banking systems are contacted.
      </div>
      <div className="demo-grid">
        {bankingExamples.map((example) => (
          <article className="panel demo-card" key={example.id}>
            <div className="demo-card-top">
              <span className="tag">{example.category}</span>
              <code className="demo-filename">{example.name}</code>
            </div>
            <h2>{example.title}</h2>
            <p>{example.summary}</p>
            <div className="standards-row">
              {example.standards.map((std) => (
                <span className="std-chip" key={std}>{std}</span>
              ))}
            </div>
            <pre className="demo-snippet"><code>{example.source.split('\n').slice(0, 6).join('\n')}</code></pre>
            <DnaButton className="button primary" disabled={busy} onClick={() => onLoadDemo(example)}>
              <Icon name="play" size={15} />Load & Analyze in FinTech Mode
            </DnaButton>
          </article>
        ))}
      </div>
    </>
  );
}
