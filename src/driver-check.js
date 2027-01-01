'use strict';

// Checks a file against the bundled driver list. Runs fully on the visitor's device.
(() => {
  const data = globalThis.DRIVER_DATA ?? { updated: '', drivers: [] };
  const byHash = new Map();
  for (const driver of data.drivers) for (const hash of driver.hashes) byHash.set(hash, driver);

  async function sha256(bytes) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
  }

  // The Authentihash skips the signature, so it still matches when a driver is signed again.
  // Returns the bytes it covers, or null when the file is not a Windows program.
  function signedContent(bytes) {
    if (bytes.length < 64 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) return null;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    const pe = view.getUint32(0x3c, true);
    const optional = pe + 24;
    if (optional + 168 > bytes.length || view.getUint32(pe, true) !== 0x4550) return null;
    const magic = view.getUint16(optional, true);
    if (magic !== 0x10b && magic !== 0x20b) return null;
    const checksum = optional + 64;
    const certEntry = optional + (magic === 0x20b ? 112 : 96) + 4 * 8;
    const certStart = view.getUint32(certEntry, true);
    const certSize = view.getUint32(certEntry + 4, true);
    const signed = certSize > 0 && certStart > certEntry && certStart + certSize <= bytes.length;
    const parts = [bytes.subarray(0, checksum), bytes.subarray(checksum + 4, certEntry)];
    if (signed) parts.push(bytes.subarray(certEntry + 8, certStart), bytes.subarray(certStart + certSize));
    else parts.push(bytes.subarray(certEntry + 8), new Uint8Array((8 - bytes.length % 8) % 8));
    const result = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) { result.set(part, offset); offset += part.length; }
    return result;
  }

  async function checkFile(buffer) {
    const bytes = new Uint8Array(buffer);
    const hash = await sha256(bytes);
    const content = signedContent(bytes);
    const authentihash = content && await sha256(content);
    return { sha256: hash, authentihash, driver: byHash.get(hash) ?? byHash.get(authentihash) ?? null };
  }

  globalThis.DriverCheck = {
    updated: data.updated,
    drivers: data.drivers,
    find: (hash) => byHash.get(hash.toLowerCase()) ?? null,
    checkFile
  };
})();
