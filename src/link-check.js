'use strict';

// Judges the address itself and, when known, facts about its domain. It never opens the link.
(() => {
  const PROGRAM = /\.(exe|scr|com|pif|msi|bat|cmd|ps1|vbs|js|hta|lnk|jar|apk|dmg|iso|img)$/i;
  const DOUBLE = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|mp[34]|txt|zip)\.(exe|scr|com|pif|bat|cmd|ps1|vbs|js|hta|lnk|jar)$/i;
  const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'rb.gy', 'goo.gl', 'ow.ly', 'shorturl.at', 't.ly']);
  const HOSTS = ['cdn.discordapp.com', 'media.discordapp.net', 'mediafire.com', 'mega.nz', 'gofile.io', 'dropbox.com', 'drive.google.com', 'pastebin.com', 'raw.githubusercontent.com', 'anonfiles.com', 'transfer.sh'];

  // Accepts full links and bare ones such as example.com/setup.exe.
  function parse(text) {
    const value = /^[a-z][a-z\d+.-]*:/i.test(text) ? text : `https://${text}`;
    if (/\s/.test(text) || !URL.canParse(value)) return null;
    const url = new URL(value);
    return /^https?:$/.test(url.protocol) && /[.:]/.test(url.hostname) ? url : null;
  }

  const NEW_DAYS = 30;
  const age = (days) => (days < 1 ? 'today' : days === 1 ? 'yesterday' : days < 60 ? `${days} days ago` : days < 730 ? `${Math.floor(days / 30)} months ago` : `${Math.floor(days / 365)} years ago`);

  function check(url, domain = null) {
    const findings = [];
    const add = (severity, title, description, evidence = []) => findings.push({ severity, title, description, evidence, locations: [] });
    const host = url.hostname.replace(/^www\./, '');
    let file = url.pathname.split('/').pop();
    try { file = decodeURIComponent(file); } catch { /* keep the raw name */ }

    if (url.username || url.password) add('high', 'Hides where it really goes', 'The part before the @ sign is not the website. This link opens the address after it.', [`Real site: ${url.hostname}`]);
    if (DOUBLE.test(file)) add('high', 'The file pretends to be a document', 'The name has two endings. It looks like a document or picture, but it is a program.', [file]);
    if (/^(\d{1,3}\.){3}\d{1,3}$|^\[/.test(url.hostname)) add('medium', 'Uses a number instead of a name', 'Real download pages almost always have a domain name.', [url.hostname]);
    if (/(^|\.)xn--/.test(url.hostname)) add('medium', 'Uses special letters in its name', 'Letters from other alphabets can imitate a well-known site. Many honest sites use them too.', [url.hostname]);
    if (SHORTENERS.has(host)) add('medium', 'Shortened link', 'You cannot see where it leads. Ask the sender for the full address.', [host]);
    if (url.protocol === 'http:') add('medium', 'Not encrypted', 'Anyone on the same network could change the file while you download it.', ['http://']);
    if (url.port && !['80', '443', '8080', '8443'].includes(url.port)) add('low', 'Unusual port', 'Public websites rarely use one.', [`:${url.port}`]);
    if (PROGRAM.test(file) && !DOUBLE.test(file)) add('low', 'Downloads something that can run', 'Only open it if you expected a program and trust its maker.', [file]);
    if (HOSTS.some((name) => host === name || host.endsWith(`.${name}`))) add('low', 'Anyone can upload here', 'The site is well known, but it does not vouch for the files people share on it.', [host]);

    if (domain?.blocked) findings.unshift({ severity: 'high', title: 'Blocked as malware or phishing', description: 'Cloudflare’s public security filter refuses to open this domain.', evidence: [domain.domain], locations: [] });
    if (domain?.exists === false) add('medium', 'This domain does not exist', 'The name has no record on the internet. It may be misspelled or already taken down.', [domain.domain]);
    if (domain?.ageDays != null && domain.ageDays < NEW_DAYS) add('medium', 'Very new domain', 'Scam sites are often only days old. Honest new sites look the same, so be careful with downloads and logins.', [`Registered ${domain.registered}`]);
    const order = { high: 0, medium: 1, low: 2 };
    findings.sort((a, b) => order[a.severity] - order[b.severity]);

    const facts = [['Website', url.hostname], ['Encrypted', url.protocol === 'https:' ? 'Yes' : 'No']];
    if (domain?.registered) facts.push(['Registered', `${domain.registered} (${age(domain.ageDays)})${domain.registeredName !== url.hostname ? `, as ${domain.registeredName}` : ''}`]);
    if (domain?.registrar) facts.push(['Registrar', domain.registrar]);
    if (domain?.blocked != null && domain.exists) facts.push(['Malware filter', domain.blocked ? 'Blocked' : 'Not blocked']);
    const gaps = ['The link was not opened and the file behind it was not checked. Download it without opening it, then drop it on the scanner.'];
    if (!domain || domain.blocked == null) gaps.push('The malware filter could not be asked about this address.');
    if (!domain?.registered && domain?.exists !== false) gaps.push('We could not find out when the domain was registered. Some registries do not publish it.');

    const high = findings.some((finding) => finding.severity === 'high');
    const medium = findings.some((finding) => finding.severity === 'medium');
    return {
      kind: 'link', fileName: url.hostname, address: url.href, findings,
      verdict: domain?.blocked ? 'malicious' : high || medium ? 'suspicious' : findings.length ? 'low' : 'none',
      facts, gaps
    };
  }

  globalThis.LinkCheck = { parse, check };
})();
