import React, { useEffect, useState } from 'react';
import { fetchBenchmark } from './api';
import { DnaButton } from './DnaButton';
import { Icon } from './Icon';

export function BenchmarkView() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function runSuite(signal) {
    setLoading(true);
    setError('');
    try {
      const result = await fetchBenchmark(signal);
      if (!signal?.aborted) setData(result);
    } catch (err) {
      if (!signal?.aborted) setError(err.message || 'Could not run benchmark suite.');
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    runSuite(controller.signal);
    return () => controller.abort();
  }, []);

  const pct = (value) => `${(value * 100).toFixed(1)}%`;

  return (
    <>
      <div className="page-heading">
        <div>
          <h1>Research & Benchmark Evaluation</h1>
          <p>
            Reproducible evaluation across {data?.dataset_size ?? 26} labelled synthetic banking and FinTech Python test cases
            (insecure vulnerabilities and secure controls).
          </p>
        </div>
        <DnaButton className="button primary" disabled={loading} onClick={() => runSuite()}>
          <Icon name="play" size={15} />{loading ? 'Running Benchmark…' : 'Re-run Live Benchmark'}
        </DnaButton>
      </div>

      {error && <p className="notice warning" role="alert">{error}</p>}
      {!data && loading && <p className="notice">Executing AST analysis, repairs, and isolated functional verification…</p>}

      {data && (
        <>
          <div className="dashboard-grid benchmark-kpis">
            <div className="dash-card"><span>Accuracy</span><strong>{pct(data.metrics.accuracy)}</strong></div>
            <div className="dash-card"><span>Precision</span><strong>{pct(data.metrics.precision)}</strong></div>
            <div className="dash-card"><span>Recall</span><strong>{pct(data.metrics.recall)}</strong></div>
            <div className="dash-card"><span>F1-Score</span><strong>{pct(data.metrics.f1_score)}</strong></div>
            <div className="dash-card"><span>False Positive Rate</span><strong>{pct(data.metrics.false_positive_rate)}</strong></div>
            <div className="dash-card dash-repaired"><span>Repair Success</span><strong>{pct(data.metrics.repair_success_rate)}</strong></div>
            <div className="dash-card dash-repaired"><span>Functional Correctness</span><strong>{pct(data.metrics.functional_correctness_rate)}</strong></div>
            <div className="dash-card"><span>Avg Analysis / Repair</span><strong>{data.metrics.avg_analysis_ms} / {data.metrics.avg_repair_ms} ms</strong></div>
          </div>

          <section className="panel history-panel" aria-label="Confusion Matrix and Dataset Breakdown">
            <div className="panel-header">
              <Icon name="shield" />
              <h2>Confusion Matrix & Case Results</h2>
              <span className="cm-summary">
                TP: {data.confusion_matrix.tp} · TN: {data.confusion_matrix.tn} · FP: {data.confusion_matrix.fp} · FN: {data.confusion_matrix.fn}
                {' · '}Repaired: {data.counts.repair_succeeded}/{data.counts.repair_attempted}
                {' · '}Functional Tests: {data.counts.functional_passed}/{data.counts.functional_tested}
              </span>
            </div>
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Category</th>
                  <th>Description</th>
                  <th>Expected</th>
                  <th>Detected</th>
                  <th>Outcome</th>
                  <th>Repair</th>
                  <th>Functional</th>
                  <th>Time (ms)</th>
                </tr>
              </thead>
              <tbody>
                {data.cases.map((c) => (
                  <tr key={c.id}>
                    <td><code>{c.id}</code></td>
                    <td>{c.category}</td>
                    <td>{c.description}</td>
                    <td>{c.expected.length ? c.expected.join(', ') : 'Secure (None)'}</td>
                    <td>{c.detected.length ? c.detected.join(', ') : 'None'}</td>
                    <td><span className={`outcome-tag outcome-${c.outcome}`}>{c.outcome}</span></td>
                    <td>{c.repair_status}</td>
                    <td>{c.functional_correct === null ? '—' : (c.functional_correct ? 'Pass' : 'Fail')}</td>
                    <td>{c.analysis_ms}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </>
      )}
    </>
  );
}
