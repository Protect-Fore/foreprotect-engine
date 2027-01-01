#!/usr/bin/env node
// Checks one file or link. Usage: node cli.mjs <file or link> [--json]
import { readFile, stat } from 'node:fs/promises';
import { basename } from 'node:path';
import './src/drivers.js';
import './src/driver-check.js';
import './src/analyzer.js';
import './src/link-check.js';

const MAX_SIZE = 100 * 1024 * 1024;
const args = process.argv.slice(2);
const target = args.find((arg) => arg !== '--json');
if (!target) { console.error('Usage: node cli.mjs <file or link> [--json]'); process.exit(2); }

// Names inside a file are chosen by its author. Control characters could change what the terminal shows.
const clean = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '?');

let report;
try {
  if (/^https?:\/\//i.test(target)) {
    const url = LinkCheck.parse(target);
    if (!url) throw new Error('This is not a valid web address.');
    report = LinkCheck.check(url);
  } else {
    if ((await stat(target)).size > MAX_SIZE) throw new Error('This file is larger than 100 MB.');
    report = await Analyzer.analyze(basename(target), await readFile(target));
  }
} catch (error) { console.error(error.message); process.exit(2); }

if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
else {
  console.log(`${clean(report.fileName)}: ${report.verdict}`);
  if (report.sha256) console.log(`SHA-256 ${report.sha256}`);
  for (const finding of report.findings) {
    console.log(`\n[${finding.severity}] ${clean(finding.title)}\n  ${clean(finding.description)}`);
    if (finding.evidence.length) console.log(`  Evidence: ${finding.evidence.map(clean).join(', ')}`);
  }
  for (const gap of report.gaps) console.log(`\nNot checked: ${gap}`);
}
process.exitCode = ['malicious', 'high', 'vulnerable', 'suspicious'].includes(report.verdict) ? 1 : report.verdict === 'unknown' ? 2 : 0;
