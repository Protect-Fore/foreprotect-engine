// Behaviour tests with harmless, made-up files. Run: npm test
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { deflateRawSync } from 'node:zlib';

await import('../src/drivers.js');
await import('../src/driver-check.js');
await import('../src/analyzer.js');
await import('../src/link-check.js');

const bytes = (text, encoding = 'latin1') => Buffer.from(text, encoding);
const scan = (name, data) => Analyzer.analyze(name, new Uint8Array(data));
const titles = (report) => report.findings.map((finding) => finding.title);

function zip(files, { encrypted = false } = {}) {
  const parts = [];
  const central = [];
  let offset = 0;
  for (const [name, data] of Object.entries(files)) {
    const packed = deflateRawSync(data);
    const label = Buffer.from(name);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(8, 8); local.writeUInt32LE(packed.length, 18); local.writeUInt16LE(label.length, 26);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0); entry.writeUInt16LE(encrypted ? 1 : 0, 8); entry.writeUInt16LE(8, 10); entry.writeUInt32LE(packed.length, 20);
    entry.writeUInt16LE(label.length, 28); entry.writeUInt32LE(offset, 42);
    parts.push(local, label, packed);
    central.push(entry, label);
    offset += 30 + label.length + packed.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 10); end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, directory, end]);
}

const WEBHOOK = 'https://discord.com/api/webhooks/0/test';

test('plain text has no findings', async () => assert.equal((await scan('notes.txt', bytes('hello world'))).verdict, 'none'));

test('theft together with a webhook is high risk', async () => {
  const report = await scan('tool.bin', bytes(`Login Data cookies.sqlite key4.db ${WEBHOOK}`));
  assert.equal(report.verdict, 'high');
  assert.ok(titles(report).includes('Looks for saved browser logins'));
});

test('UTF-16 text is found too', async () => assert.equal((await scan('tool.bin', bytes(`discordcanary lightcord ${WEBHOOK}`, 'utf16le'))).verdict, 'high'));

test('a webhook alone is not an alarm', async () => assert.equal((await scan('bot.txt', bytes(WEBHOOK))).verdict, 'low'));

test('text split between two chunks is found', async () => {
  const report = await scan('big.bin', Buffer.concat([Buffer.alloc((1 << 20) - 10, 46), bytes(WEBHOOK)]));
  assert.equal(titles(report).length, 1);
});

test('double ending is high risk', async () => assert.equal((await scan('invoice.pdf.exe', bytes('x'))).verdict, 'high'));
test('a version number is not a double ending', async () => assert.equal((await scan('setup.1.2.exe', bytes('x'))).verdict, 'none'));
test('library names are not double endings', async () => {
  assert.equal((await scan('Handlers.Pdf.dll', bytes('x'))).verdict, 'none');
  assert.equal((await scan('site.zip', zip({ 'lib/jquery.zip.js': bytes('x') }))).verdict, 'none');
  assert.equal((await scan('invoice.pdf.js', bytes('x'))).verdict, 'high');
});
test('reversed name is high risk', async () => assert.equal((await scan('photo\u202egpj.exe', bytes('x'))).verdict, 'high'));

test('classes of one jar are judged together', async () => {
  const report = await scan('mod.jar', zip({ 'a/A.class': bytes('func_148254_d launcher_accounts.json'), 'a/B.class': bytes(WEBHOOK) }));
  assert.equal(report.verdict, 'high');
  assert.ok(report.findings.some((finding) => finding.locations.includes('a/A.class')));
});

test('unrelated files in a zip are judged apart', async () => {
  const report = await scan('files.zip', zip({ 'a.txt': bytes('func_148254_d launcher_accounts.json'), 'b.txt': bytes(WEBHOOK) }));
  assert.equal(report.verdict, 'suspicious');
});

test('a program hidden in a nested zip is found', async () => {
  const report = await scan('outer.zip', zip({ 'inner.zip': zip({ 'photo.jpg.scr': bytes('x') }) }));
  assert.equal(report.verdict, 'high');
  assert.deepEqual(report.findings[0].locations, ['inner.zip › photo.jpg.scr']);
});

test('a locked zip cannot be judged', async () => {
  const report = await scan('locked.zip', zip({ 'a.txt': bytes('x') }, { encrypted: true }));
  assert.equal(report.verdict, 'unknown');
  assert.equal(report.gaps.length, 1);
});

test('a damaged zip does not crash', async () => assert.equal((await scan('bad.zip', bytes('PK\x03\x04broken'))).verdict, 'unknown'));
test('a damaged program does not crash', async () => assert.equal((await scan('bad.exe', bytes('MZ'))).verdict, 'unknown'));
test('a zip bomb stops at the limit', async () => {
  const report = await scan('bomb.zip', zip({ 'zero.bin': Buffer.alloc(80 << 20) }));
  assert.equal(report.verdict, 'unknown');
});

test('random damage never throws', async () => {
  const base = zip({ 'a.class': bytes('abc'), 'b/c.txt': bytes('def') });
  for (let seed = 1; seed < 300; seed++) {
    const copy = Buffer.from(base);
    for (let i = 0; i < 4; i++) copy[(seed * 7919 + i * 104729) % copy.length] = (seed * 31 + i * 17) & 255;
    await scan('x.jar', copy);
  }
});

test('sha-256 is correct', async () => {
  const data = bytes('abc');
  assert.equal((await scan('a.txt', data)).sha256, createHash('sha256').update(data).digest('hex'));
});

const link = (text) => LinkCheck.check(LinkCheck.parse(text));
test('links', () => {
  assert.equal(link('https://example.com/').verdict, 'none');
  assert.equal(link('example.com/setup.exe').verdict, 'low');
  assert.equal(link('https://example.com/report.pdf.exe').verdict, 'suspicious');
  assert.equal(link('https://google.com@evil.example/a').findings[0].title, 'Hides where it really goes');
  assert.equal(link('http://192.0.2.1/a.exe').verdict, 'suspicious');
  assert.equal(link('https://bit.ly/abc').verdict, 'suspicious');
  const known = { domain: 'example.com', exists: true, blocked: false, registeredName: 'example.com', registered: '1995-08-14', ageDays: 11000, registrar: 'x' };
  const check = (domain) => LinkCheck.check(LinkCheck.parse('https://example.com/'), domain);
  assert.equal(check(known).verdict, 'none');
  assert.equal(check({ ...known, blocked: true }).verdict, 'malicious');
  assert.equal(check({ ...known, ageDays: 3 }).verdict, 'suspicious');
  assert.equal(check({ ...known, exists: false, registered: null, ageDays: null }).verdict, 'suspicious');
  for (const bad of ['javascript:alert(1)', 'file:///c:/x', 'hello', 'two words.com']) assert.equal(LinkCheck.parse(bad), null);
  assert.doesNotThrow(() => link('https://example.com/%E0%A4%A'));
});
