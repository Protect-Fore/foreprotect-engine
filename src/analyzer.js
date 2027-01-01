'use strict';

// Static file analysis. Reads files, never runs them, never uses the network.
// Runs in a Web Worker on the site and in Node for the tests.
(() => {
  const LIMITS = { chunk: 1 << 20, overlap: 512, depth: 3, entries: 5000, entry: 64 << 20, total: 256 << 20 };

  // `min` is how many different patterns must appear before a rule counts.
  const RULES = [
    { id: 'browser', severity: 'high', min: 3, title: 'Looks for saved browser logins', why: 'Names several files and functions used to read the passwords and cookies that browsers store.',
      any: ['login data', 'logins.json', 'key4.db', 'cookies.sqlite', '\\web data', '\\local state', 'cryptunprotectdata', 'encrypted_key'] },
    { id: 'discord', severity: 'high', min: 2, title: 'Looks for Discord login tokens', why: 'Names the folders where several Discord versions keep the key to your account.',
      any: ['discordcanary', 'discordptb', 'lightcord', 'discord\\local storage\\leveldb', 'discord/local storage/leveldb'] },
    { id: 'wallet', severity: 'high', min: 2, title: 'Looks for cryptocurrency wallets', why: 'Names the files of several wallet programs.',
      any: ['exodus.wallet', 'wallet.dat', '\\electrum\\wallets', '\\atomic\\local storage', 'nkbihfbeogaeaoehlefnkodbefgpgknn', '\\ethereum\\keystore', '\\coinomi\\'] },
    { id: 'session', severity: 'high', min: 2, title: 'Looks for Minecraft accounts', why: 'Names account files of several launchers, or functions that return your login session.',
      any: ['launcher_accounts.json', 'func_148254_d', 'method_1674', 'microsoft_accounts.json', 'lunarclient/settings/game/accounts.json', '.feather/accounts.json'] },
    { id: 'exfil', severity: 'medium', min: 1, title: 'Can send data to a chat or drop service', why: 'Contains an address that is often used to send stolen data. Some honest programs use these services too.',
      any: ['discord.com/api/webhooks/', 'discordapp.com/api/webhooks/', 'api.telegram.org/bot', 'webhook.site/', 'api.gofile.io', 'transfer.sh/'] },
    { id: 'evasion', severity: 'high', min: 1, title: 'Can switch off Windows protection', why: 'Contains settings or commands that turn off Microsoft Defender or hide files from it.',
      any: ['disableantispyware', 'add-mppreference', 'set-mppreference', '\\windows defender\\exclusions'] },
    { id: 'ransom', severity: 'high', min: 1, title: 'Can delete Windows backups', why: 'Contains commands that remove restore points. Ransomware does this so files cannot be recovered.',
      any: ['vssadmin delete shadows', 'vssadmin.exe delete shadows', 'wmic shadowcopy delete', 'wbadmin delete catalog'] },
    { id: 'inject', severity: 'medium', min: 3, title: 'Can put code into other programs', why: 'Uses a group of functions that write and start code inside another running program. Debuggers and game tools do this too.',
      any: ['createremotethread', 'writeprocessmemory', 'virtualallocex', 'ntunmapviewofsection', 'queueuserapc', 'setthreadcontext', 'ntcreatethreadex'] },
    { id: 'hidden', severity: 'medium', min: 1, title: 'Runs hidden commands', why: 'Starts PowerShell in a way that hides its window or its commands.',
      any: ['-encodedcommand', '-windowstyle hidden', '-w hidden', 'powershell -enc ', 'powershell.exe -enc ', '-nop -w'] },
    { id: 'download', severity: 'medium', min: 1, title: 'Downloads files with system tools', why: 'Uses a command that fetches files from the internet. Droppers work this way, and so do some installers.',
      any: ['urldownloadtofile', '.downloadstring(', '.downloadfile(', 'certutil -urlcache', 'certutil.exe -urlcache', 'bitsadmin /transfer'] },
    { id: 'persist', severity: 'low', min: 1, title: 'Can start with Windows', why: 'Refers to the places Windows uses to start programs at sign-in. Common in normal software.',
      any: ['currentversion\\run', 'schtasks /create', 'schtasks.exe /create', '\\start menu\\programs\\startup'] },
    { id: 'keys', severity: 'low', min: 1, title: 'Can read key presses', why: 'Uses a function that can see the keyboard. Games and shortcut tools use it too.',
      any: ['setwindowshookex', 'getasynckeystate'] },
    { id: 'capture', severity: 'low', min: 1, title: 'Can use the camera or microphone', why: 'Uses functions that record video or sound.',
      any: ['capcreatecapturewindow', 'waveinopen', 'aforge.video'] },
    { id: 'sandbox', severity: 'medium', min: 3, title: 'Checks whether it is being analyzed', why: 'Names several tools and virtual machines used by malware analysts.',
      any: ['vboxservice', 'vboxtray', 'vmtoolsd', 'sbiedll.dll', 'wireshark.exe', 'x64dbg.exe', 'processhacker.exe', 'procmon.exe'] },
    { id: 'family', severity: 'high', min: 1, title: 'Names a known RAT or stealer', why: 'Contains the name of known malware. Security tools may contain these names as well.',
      any: ['asyncrat', 'njrat', 'quasar.client', 'xworm', 'venomrat', 'nanocore client', 'redline.client', 'stealerium', 'blank grabber', 'skuld'] }
  ];
  const RULE = Object.fromEntries(RULES.map((rule) => [rule.id, rule]));
  const THEFT = ['browser', 'discord', 'wallet', 'session'];

  // Endings that start something on a double click. DLL and SYS files do not.
  const PROGRAM_EXT = new Set(['exe', 'scr', 'com', 'pif', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'lnk', 'jar']);
  const PE_EXT = new Set(['exe', 'dll', 'scr', 'sys', 'com', 'ocx', 'cpl', 'pif', 'drv', 'efi', 'mui', 'node', 'pyd', 'ax', 'tlb', 'winmd', 'xll', 'asi', 'bin', 'tmp', 'dat', 'addin', 'msstyles', 'acm', 'tsp', 'ime', 'rll', 'iec', 'vst3']);
  const DECOY_EXT = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'gif', 'mp3', 'mp4', 'avi', 'mkv', 'txt', 'zip', 'rar', 'csv']);
  const SCRIPT_EXT = { bat: 'Batch script', cmd: 'Batch script', ps1: 'PowerShell script', vbs: 'VBScript', vbe: 'Encoded VBScript', js: 'JavaScript file', jse: 'Encoded JavaScript', wsf: 'Windows script', hta: 'HTML application', py: 'Python script', sh: 'Shell script' };
  const TEST_FILE = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

  const latin = new TextDecoder('latin1');
  const extension = (name) => (/\.([a-z0-9]{1,8})$/i.exec(name.trim())?.[1] ?? '').toLowerCase();
  const has = (bytes, signature, at = 0) => signature.every((value, i) => bytes[at + i] === value);
  const viewOf = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.length);

  function detectType(name, bytes) {
    const ext = extension(name);
    if (has(bytes, [0x4d, 0x5a])) return { id: 'pe', label: 'Windows program' };
    if (has(bytes, [0x50, 0x4b, 3, 4]) || has(bytes, [0x50, 0x4b, 5, 6])) return { id: 'zip', label: 'ZIP archive' };
    if (latin.decode(bytes.subarray(0, 1024)).includes('%PDF-')) return { id: 'pdf', label: 'PDF document' };
    if (has(bytes, [0x52, 0x61, 0x72, 0x21])) return { id: 'closed', label: 'RAR archive' };
    if (has(bytes, [0x37, 0x7a, 0xbc, 0xaf])) return { id: 'closed', label: '7z archive' };
    if (has(bytes, [0x1f, 0x8b])) return { id: 'closed', label: 'GZIP archive' };
    if (has(bytes, [0x4d, 0x53, 0x43, 0x46])) return { id: 'closed', label: 'CAB archive' };
    if (has(bytes, [0xd0, 0xcf, 0x11, 0xe0])) return { id: 'ole', label: ext === 'msi' ? 'Windows installer' : 'Office 97-2003 document' };
    if (has(bytes, [0x4c, 0, 0, 0, 1, 0x14, 2])) return { id: 'lnk', label: 'Windows shortcut' };
    if (has(bytes, [0x7f, 0x45, 0x4c, 0x46])) return { id: 'elf', label: 'Linux program' };
    if (has(bytes, [0xca, 0xfe, 0xba, 0xbe])) return { id: 'class', label: 'Java class' };
    if (has(bytes, [0x89, 0x50, 0x4e, 0x47])) return { id: 'media', label: 'PNG image' };
    if (has(bytes, [0xff, 0xd8, 0xff])) return { id: 'media', label: 'JPEG image' };
    if (has(bytes, [0x47, 0x49, 0x46, 0x38])) return { id: 'media', label: 'GIF image' };
    if (Object.hasOwn(SCRIPT_EXT, ext)) return { id: 'script', label: SCRIPT_EXT[ext] };
    return { id: 'other', label: 'Other or plain text' };
  }

  function entropy(bytes) {
    const counts = new Uint32Array(256);
    for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
    let bits = 0;
    for (const count of counts) if (count) bits -= (count / bytes.length) * Math.log2(count / bytes.length);
    return bits;
  }

  function readPE(bytes) {
    if (bytes.length < 64) return null;
    const view = viewOf(bytes);
    const pe = view.getUint32(0x3c, true);
    if (pe + 24 + 96 > bytes.length || view.getUint32(pe, true) !== 0x4550) return null;
    const optional = pe + 24;
    const optionalSize = view.getUint16(pe + 20, true);
    const directories = optional + (view.getUint16(optional, true) === 0x20b ? 112 : 96);
    const directory = (i) => (directories + i * 8 + 8 <= Math.min(bytes.length, optional + optionalSize) ? view.getUint32(directories + i * 8 + 4, true) : 0);
    const packed = [];
    for (let i = 0; i < Math.min(view.getUint16(pe + 6, true), 96); i++) {
      const at = optional + optionalSize + i * 40;
      if (at + 40 > bytes.length) break;
      const size = view.getUint32(at + 16, true);
      const start = view.getUint32(at + 20, true);
      if (view.getUint32(at + 36, true) & 0x20000000 && size > 4096 && entropy(bytes.subarray(start, start + size)) > 7.2) {
        packed.push(latin.decode(bytes.subarray(at, at + 8)).replace(/\0.*$/, '').replace(/[^\x20-\x7e]/g, '?') || 'unnamed');
      }
    }
    return {
      arch: { 0x14c: '32-bit', 0x8664: '64-bit', 0xaa64: 'ARM64' }[view.getUint16(pe + 4, true)] ?? 'Unknown',
      signed: directory(4) > 0,
      dotnet: directory(14) > 0,
      packed
    };
  }

  function matchRules(bytes, hits, location) {
    for (let at = 0; at < bytes.length; at += LIMITS.chunk) {
      // Dropping zero bytes lets one search find both ASCII and UTF-16 text.
      const text = latin.decode(bytes.subarray(at, at + LIMITS.chunk + LIMITS.overlap)).replaceAll('\0', '').toLowerCase();
      for (const rule of RULES) {
        for (const pattern of rule.any) {
          if (!hits.get(rule.id)?.found.has(pattern) && text.includes(pattern)) {
            if (!hits.has(rule.id)) hits.set(rule.id, { found: new Set(), locations: new Set() });
            hits.get(rule.id).found.add(pattern);
            hits.get(rule.id).locations.add(location);
          }
        }
      }
    }
  }

  function readZip(bytes) {
    const view = viewOf(bytes);
    let end = -1;
    for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) {
      if (view.getUint32(i, true) === 0x06054b50) { end = i; break; }
    }
    if (end < 0) return null;
    const count = view.getUint16(end + 10, true);
    let at = view.getUint32(end + 16, true);
    if (count === 0xffff || at === 0xffffffff) return null;
    const entries = [];
    for (let i = 0; i < count; i++) {
      if (at + 46 > bytes.length || view.getUint32(at, true) !== 0x02014b50) return null;
      const nameLength = view.getUint16(at + 28, true);
      entries.push({
        name: new TextDecoder().decode(bytes.subarray(at + 46, at + 46 + nameLength)),
        encrypted: (view.getUint16(at + 8, true) & 1) === 1,
        method: view.getUint16(at + 10, true),
        packed: view.getUint32(at + 20, true),
        header: view.getUint32(at + 42, true)
      });
      at += 46 + nameLength + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
    }
    return entries;
  }

  // Returns null when the entry cannot be read or is larger than allowed.
  async function unpack(bytes, entry, limit) {
    const view = viewOf(bytes);
    if (entry.header + 30 > bytes.length || view.getUint32(entry.header, true) !== 0x04034b50) return null;
    const start = entry.header + 30 + view.getUint16(entry.header + 26, true) + view.getUint16(entry.header + 28, true);
    const data = bytes.subarray(start, start + entry.packed);
    if (entry.method === 0) return data.length <= limit ? data : null;
    if (entry.method !== 8) return null;
    const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
    const parts = [];
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > limit) { reader.cancel().catch(() => {}); return null; }
        parts.push(value);
      }
    } catch { return null; }
    const result = new Uint8Array(size);
    let offset = 0;
    for (const part of parts) { result.set(part, offset); offset += part.length; }
    return result;
  }

  function checkName(name, type, report, location, packed) {
    const base = name.split(/[\\/]/).pop();
    const parts = base.toLowerCase().split('.').map((part) => part.trim());
    const ext = extension(base);
    if (/[\u202a-\u202e\u2066-\u2069]/.test(base)) {
      add(report, 'high', 'Uses an invisible character to fake its name', 'The name contains a hidden character that reverses text, so the real file type looks different.', location, [], true);
    }
    // Names like jquery.zip.js are normal inside archives.
    const library = packed && ext === 'js';
    if (parts.length > 2 && !library && PROGRAM_EXT.has(ext) && DECOY_EXT.has(parts.at(-2))) {
      add(report, 'high', 'Pretends to be a document', 'The name has two endings. It looks like a document or picture, but opening it starts a program.', location, [parts.slice(-2).join('.')], true);
    }
    if (type.id === 'pe' && DECOY_EXT.has(ext)) {
      add(report, 'high', 'Its content does not match its name', 'The file is a Windows program, but its name says it is something else.', location, ['.' + ext], true);
    }
  }

  function add(report, severity, title, description, location, evidence = [], decisive = false) {
    const same = report.findings.find((finding) => finding.title === title);
    if (!same) report.findings.push({ severity, title, description, decisive, locations: [location], evidence: [...evidence] });
    else {
      same.decisive ||= decisive;
      if (!same.locations.includes(location)) same.locations.push(location);
      for (const item of evidence) if (!same.evidence.includes(item)) same.evidence.push(item);
    }
  }

  function applyRules(hits, report) {
    const active = new Set();
    for (const [id, hit] of hits) if (hit.found.size >= RULE[id].min) active.add(id);
    // Combinations matter more than single signs.
    const theft = THEFT.some((id) => active.has(id));
    const decisive = active.has('ransom') || (theft && active.has('exfil'))
      || (active.has('evasion') && ['exfil', 'download', 'hidden', 'inject', 'family'].some((id) => active.has(id)))
      || (active.has('family') && ['exfil', 'persist', 'inject', 'keys', 'sandbox'].some((id) => active.has(id)));
    for (const id of active) {
      const rule = RULE[id];
      for (const location of hits.get(id).locations) add(report, rule.severity, rule.title, rule.why, location, hits.get(id).found, decisive && rule.severity === 'high');
    }
  }

  async function inspect(name, bytes, location, depth, report, budget, sharedHits) {
    const type = detectType(name, bytes);
    checkName(name, type, report, location, depth > 0);
    const hits = sharedHits ?? new Map();

    if (type.id === 'pe') {
      const result = await globalThis.DriverCheck.checkFile(bytes);
      if (result.driver) report.drivers.push({ driver: result.driver, location });
      const pe = readPE(bytes);
      if (!pe) report.gaps.add('A Windows program is damaged or cut off.');
      else {
        if (depth === 0) report.pe = pe;
        if (pe.packed.length) add(report, 'low', 'Its code is compressed or encrypted', 'The code cannot be read as it is, so other signs may be hidden. Installers and games do this too.', location, pe.packed);
      }
    }

    if (type.id === 'pdf') {
      const text = latin.decode(bytes);
      const found = ['/JavaScript', '/Launch', '/EmbeddedFile'].filter((key) => text.includes(key));
      if (found.length) add(report, found.includes('/Launch') ? 'high' : 'low', 'PDF with active content', 'The document contains scripts, attached files or commands. Forms use scripts too.', location, found);
    }
    if (type.id === 'ole' && /V\0B\0A\0|_VBA_PROJECT/.test(latin.decode(bytes))) {
      add(report, 'medium', 'Contains macros', 'The document can run code when you allow it. Do not click Enable Content unless you trust the sender.', location);
    }
    if (type.id === 'closed') report.gaps.add(`The contents of a ${type.label} cannot be opened here. Extract it, then check the files inside.`);

    if (type.id === 'zip') {
      const entries = readZip(bytes);
      if (!entries) { report.gaps.add('An archive is damaged or uses a format that cannot be read here.'); matchRules(bytes, hits, location); }
      else {
        const names = entries.map((entry) => entry.name);
        const isJava = names.some((item) => item.endsWith('.class')) || extension(name) === 'jar';
        const isOffice = names.includes('[Content_Types].xml') && names.some((item) => /^(word|xl|ppt)\//.test(item));
        if (isJava) type.label = 'Java archive';
        if (isOffice) type.label = 'Office document';
        if (depth === 0) report.entries = entries.filter((entry) => !entry.name.endsWith('/')).length;
        if (isOffice && names.some((item) => /vbaProject\.bin$/i.test(item))) {
          add(report, 'medium', 'Contains macros', 'The document can run code when you allow it. Do not click Enable Content unless you trust the sender.', location);
        }
        if (entries.some((entry) => entry.encrypted)) report.gaps.add('Part of the archive is locked with a password, so it was not checked.');
        // Classes of one Java program are judged together, other files one by one.
        const shared = isJava ? hits : undefined;
        for (const entry of entries) {
          if (entry.encrypted || entry.name.endsWith('/')) continue;
          if (depth + 1 > LIMITS.depth || budget.entries <= 0 || budget.bytes <= 0) { report.gaps.add('The archive is too large or too deeply nested to check completely.'); break; }
          budget.entries--;
          const data = await unpack(bytes, entry, Math.min(LIMITS.entry, budget.bytes));
          if (!data) { report.gaps.add('Some files in the archive could not be unpacked.'); continue; }
          budget.bytes -= data.length;
          report.scanned++;
          if (data.length) await inspect(entry.name, data, depth ? `${location} › ${entry.name}` : entry.name, depth + 1, report, budget, shared);
        }
      }
    } else if (type.id !== 'media') matchRules(bytes, hits, location);

    if (!sharedHits) applyRules(hits, report);
    return type;
  }

  async function analyze(name, buffer) {
    const bytes = new Uint8Array(buffer);
    const { sha256 } = await globalThis.DriverCheck.checkFile(bytes);
    const report = { findings: [], drivers: [], gaps: new Set(), scanned: 0, entries: 0, pe: null };
    const type = await inspect(name, bytes, name, 0, report, { entries: LIMITS.entries, bytes: LIMITS.total });

    for (const { driver, location } of report.drivers) {
      report.findings.unshift({
        severity: 'high', title: `${driver.malicious ? 'Known malicious' : 'Known vulnerable'} driver: ${driver.name}`,
        description: driver.about || 'This driver is on the LOLDrivers list.', locations: [location], evidence: [],
        link: `https://www.loldrivers.io/drivers/${driver.id}/`
      });
    }

    const order = { high: 0, medium: 1, low: 2 };
    report.findings.sort((a, b) => order[a.severity] - order[b.severity]);
    const count = (severity) => report.findings.filter((finding) => finding.severity === severity).length;
    let verdict;
    if (sha256 === TEST_FILE) {
      verdict = 'malicious';
      report.findings = [{ severity: 'high', title: 'EICAR test file', description: 'A harmless file that every security product reports on purpose. It shows that the scanner works.', locations: [name], evidence: [] }];
    } else if (report.drivers.some(({ driver }) => driver.malicious)) verdict = 'malicious';
    else if (report.findings.some((finding) => finding.decisive)) verdict = 'high';
    else if (report.drivers.length) verdict = 'vulnerable';
    else if (count('high') || count('medium') >= 2) verdict = 'suspicious';
    else if (report.gaps.size) verdict = 'unknown';
    else verdict = report.findings.length ? 'low' : 'none';

    const facts = [['Type', type.label]];
    if (report.pe) {
      facts.push(['Built for', `${report.pe.arch}${report.pe.dotnet ? ', .NET' : ''}`]);
      facts.push(['Signature', report.pe.signed ? 'Present, not verified here' : 'None']);
    }
    if (report.entries) facts.push(['Files inside', report.entries.toLocaleString('en-US')]);

    return {
      fileName: name, size: bytes.length, sha256, verdict, facts, gaps: [...report.gaps],
      findings: report.findings.map(({ decisive, ...finding }) => finding)
    };
  }

  globalThis.Analyzer = { analyze, RULES };
})();
