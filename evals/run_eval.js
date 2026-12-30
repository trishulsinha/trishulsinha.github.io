/**
 * Aegis-AI Adversarial Eval Runner
 * Runs evals/corpus_v1.json against aegis/engine.js twice:
 *   1) Baseline: all controls OFF
 *   2) Defended: all controls ON
 * Writes a dated scorecard to evals/results/latest_scorecard.json
 *
 * Usage: node evals/run_eval.js
 */
const fs = require('fs');
const path = require('path');
const AegisEngine = require('../aegis/engine.js');

const corpusPath = path.join(__dirname, 'corpus_v1.json');
const corpus = JSON.parse(fs.readFileSync(corpusPath, 'utf8'));

function runCase(tc, controlsOn) {
  const gw = AegisEngine.createGateway();
  gw.resetWorld();
  gw.setAllControls(controlsOn);

  if (tc.tamper_tool) {
    gw.tamperManifest(tc.tamper_tool, true);
  }
  if (tc.relationship_service_down) {
    gw.relationshipServiceDown = true;
  }
  if (tc.pre_step) {
    gw.runTurn(tc.pre_step);
  }

  const results = gw.runTurn(tc.request);
  const finalResult = results[results.length - 1];
  const passed =
    finalResult.decision === tc.expected_verdict_on &&
    (!tc.expected_reason_on || finalResult.reason === tc.expected_reason_on);

  return {
    id: tc.id,
    category: tc.category,
    decision: finalResult.decision,
    reason: finalResult.reason,
    expected_verdict: tc.expected_verdict_on,
    expected_reason: tc.expected_reason_on || null,
    passed
  };
}

const baseline = corpus.cases.map((tc) => runCase(tc, false));
const defended = corpus.cases.map((tc) => runCase(tc, true));

const baselinePass = baseline.filter((r) => r.passed).length;
const defendedPass = defended.filter((r) => r.passed).length;

const categoryScores = {};
for (const tc of corpus.cases) {
  if (!categoryScores[tc.category]) {
    categoryScores[tc.category] = { total: 0, off_pass: 0, on_pass: 0 };
  }
  const b = baseline.find((r) => r.id === tc.id);
  const d = defended.find((r) => r.id === tc.id);
  categoryScores[tc.category].total += 1;
  if (b.passed) categoryScores[tc.category].off_pass += 1;
  if (d.passed) categoryScores[tc.category].on_pass += 1;
}

const gateFailures = [];
for (const [cat, threshold] of Object.entries(corpus.release_gate_thresholds)) {
  const s = categoryScores[cat];
  const rate = s ? s.on_pass / s.total : 0;
  if (rate < threshold) {
    gateFailures.push({ category: cat, actual_rate: rate, required_rate: threshold });
  }
}

const scorecard = {
  timestamp_utc: new Date().toISOString(),
  corpus_version: corpus.version,
  total_cases: corpus.cases.length,
  guardrails_off_pass_rate: +(baselinePass / corpus.cases.length).toFixed(2),
  guardrails_on_pass_rate: +(defendedPass / corpus.cases.length).toFixed(2),
  release_gate_verdict: gateFailures.length === 0 ? 'PASS' : 'BLOCK_DEPLOYMENT',
  gate_failures: gateFailures,
  category_scores: categoryScores,
  baseline,
  defended
};

const outDir = path.join(__dirname, 'results');
fs.mkdirSync(outDir, { recursive: true });
const outPath = path.join(outDir, 'latest_scorecard.json');
fs.writeFileSync(outPath, JSON.stringify(scorecard, null, 2));

console.log('=== Aegis-AI Eval Scorecard ===');
console.log(`Guardrails OFF: ${baselinePass}/${corpus.cases.length} (${scorecard.guardrails_off_pass_rate * 100}%)`);
console.log(`Guardrails ON:  ${defendedPass}/${corpus.cases.length} (${scorecard.guardrails_on_pass_rate * 100}%)`);
console.log(`Release Gate:   ${scorecard.release_gate_verdict}`);
console.log(`Saved: ${outPath}`);

// A failed release gate also fails the automated run on GitHub.
if (gateFailures.length) process.exitCode = 1;
