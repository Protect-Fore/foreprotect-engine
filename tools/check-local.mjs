// Runs the analyzer over local files to find false alarms. Usage: node tools/check-local.mjs <limit> <folder...>
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

await import('../src/drivers.js');
await import('../src/driver-check.js');
await import('../src/analyzer.js');

const [limit, ...roots] = process.argv.slice(2);
const files = [];
function walk(folder) {
  let items;
  try { items = readdirSync(folder, { withFileTypes: true }); } catch { return; }
  for (const item of items) {
    const path = join(folder, item.name);
    if (item.isDirectory()) walk(path);
    else if (/\.(exe|dll|sys|jar|zip|msi|ps1|bat|docx|pdf)$/i.test(item.name)) files.push(path);
  }
}
roots.forEach(walk);
const step = Math.max(1, files.length / Number(limit));
const totals = {};
const rules = {};
for (let i = 0; i < files.length; i += step) {
  const path = files[Math.floor(i)];
  try {
    if (statSync(path).size > 60e6) continue;
    const report = await Analyzer.analyze(path.split(/[\\/]/).pop(), readFileSync(path));
    totals[report.verdict] = (totals[report.verdict] ?? 0) + 1;
    for (const finding of report.findings) rules[finding.title] = (rules[finding.title] ?? 0) + 1;
    if (!['none', 'low', 'unknown'].includes(report.verdict)) {
      console.log(report.verdict, path, '|', report.findings.filter((f) => f.severity !== 'low').map((f) => `${f.title} [${f.evidence.slice(0, 3)}]`).join('; '));
    }
  } catch (error) { totals.error = (totals.error ?? 0) + 1; if (error.code === undefined) console.log('ERROR', path, error.stack); }
}
console.log(files.length, 'files found', totals, rules);
