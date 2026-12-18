'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const Exif = require('../js/exif.js');
const Redactor = require('../js/redactor.js');
const Anonymizer = require('../js/anonymizer.js');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error(`        ${err.stack || err.message}`);
  }
}

/* ================= BINARY TEST FIXTURE BUILDERS ================= */

function buildSyntheticJpegWithExifAndGps() {
  // Build minimal Little-Endian TIFF with IFD0 (Make, GPSInfoIFDPointer) + GPS IFD (Lat/Lon)
  const tiff = new Uint8Array(256);
  // Header: 'II', 42, offset 8
  tiff[0] = 0x49; tiff[1] = 0x49;
  tiff[2] = 0x2a; tiff[3] = 0x00;
  tiff[4] = 0x08; tiff[5] = 0x00; tiff[6] = 0x00; tiff[7] = 0x00;

  // IFD0 at offset 8: 2 entries
  tiff[8] = 0x02; tiff[9] = 0x00;
  // Entry 0: Make (0x010F), ASCII (2), count 6 ("Nikon\0") at offset 40
  tiff[10] = 0x0f; tiff[11] = 0x01;
  tiff[12] = 0x02; tiff[13] = 0x00;
  tiff[14] = 0x06; tiff[15] = 0x00; tiff[16] = 0x00; tiff[17] = 0x00;
  tiff[18] = 40; tiff[19] = 0x00; tiff[20] = 0x00; tiff[21] = 0x00;

  // Entry 1: GPSInfoIFDPointer (0x8825), LONG (4), count 1, value = 60
  tiff[22] = 0x25; tiff[23] = 0x88;
  tiff[24] = 0x04; tiff[25] = 0x00;
  tiff[26] = 0x01; tiff[27] = 0x00; tiff[28] = 0x00; tiff[29] = 0x00;
  tiff[30] = 60; tiff[31] = 0x00; tiff[32] = 0x00; tiff[33] = 0x00;

  // Next IFD = 0
  tiff[34] = 0; tiff[35] = 0; tiff[36] = 0; tiff[37] = 0;

  // "Nikon\0" at offset 40
  const makeStr = 'Nikon\0';
  for (let i = 0; i < makeStr.length; i++) tiff[40 + i] = makeStr.charCodeAt(i);

  // GPS IFD at offset 60: 4 entries
  tiff[60] = 0x04; tiff[61] = 0x00;
  // Entry 0: GPSLatitudeRef (0x0001), ASCII (2), count 2 ("S\0") inline
  tiff[62] = 0x01; tiff[63] = 0x00;
  tiff[64] = 0x02; tiff[65] = 0x00;
  tiff[66] = 0x02; tiff[67] = 0x00; tiff[68] = 0x00; tiff[69] = 0x00;
  tiff[70] = 0x53; tiff[71] = 0x00; tiff[72] = 0x00; tiff[73] = 0x00; // 'S'

  // Entry 1: GPSLatitude (0x0002), RATIONAL (5), count 3, offset 120
  tiff[74] = 0x02; tiff[75] = 0x00;
  tiff[76] = 0x05; tiff[77] = 0x00;
  tiff[78] = 0x03; tiff[79] = 0x00; tiff[80] = 0x00; tiff[81] = 0x00;
  tiff[82] = 120; tiff[83] = 0x00; tiff[84] = 0x00; tiff[85] = 0x00;

  // Entry 2: GPSLongitudeRef (0x0003), ASCII (2), count 2 ("E\0") inline
  tiff[86] = 0x03; tiff[87] = 0x00;
  tiff[88] = 0x02; tiff[89] = 0x00;
  tiff[90] = 0x02; tiff[91] = 0x00; tiff[92] = 0x00; tiff[93] = 0x00;
  tiff[94] = 0x45; tiff[95] = 0x00; tiff[96] = 0x00; tiff[97] = 0x00; // 'E'

  // Entry 3: GPSLongitude (0x0004), RATIONAL (5), count 3, offset 144
  tiff[98] = 0x04; tiff[99] = 0x00;
  tiff[100] = 0x05; tiff[101] = 0x00;
  tiff[102] = 0x03; tiff[103] = 0x00; tiff[104] = 0x00; tiff[105] = 0x00;
  tiff[106] = 144; tiff[107] = 0x00; tiff[108] = 0x00; tiff[109] = 0x00;

  const writeRational = (off, num, den) => {
    tiff[off] = num & 0xff; tiff[off + 1] = (num >> 8) & 0xff;
    tiff[off + 4] = den & 0xff; tiff[off + 5] = (den >> 8) & 0xff;
  };
  // 6 deg, 12 min, 0 sec -> -6.200000
  writeRational(120, 6, 1);
  writeRational(128, 12, 1);
  writeRational(136, 0, 1);
  // 106 deg, 50 min, 0 sec -> 106.833333
  writeRational(144, 106, 1);
  writeRational(152, 50, 1);
  writeRational(160, 0, 1);

  const exifPayload = new Uint8Array(6 + tiff.length);
  exifPayload.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 0); // "Exif\0\0"
  exifPayload.set(tiff, 6);

  const app1Len = 2 + exifPayload.length;

  // COM segment: "Secret Camera Note"
  const commentBytes = Buffer.from('Secret Camera Note', 'utf8');
  const comLen = 2 + commentBytes.length;

  // Minimal SOF0 + SOS + EOI
  const sof0 = [0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00];
  const sos = [0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xaa, 0xff, 0x00, 0xbb, 0xff, 0xd9];

  const out = [];
  out.push(0xff, 0xd8); // SOI
  out.push(0xff, 0xe1, (app1Len >> 8) & 0xff, app1Len & 0xff, ...exifPayload);
  out.push(0xff, 0xfe, (comLen >> 8) & 0xff, comLen & 0xff, ...commentBytes);
  out.push(...sof0, ...sos);
  return new Uint8Array(out);
}

function makePngChunk(type, data) {
  const len = data.length;
  const chunk = new Uint8Array(12 + len);
  Exif.writeUint32BE(chunk, 0, len);
  for (let i = 0; i < 4; i++) chunk[4 + i] = type.charCodeAt(i);
  chunk.set(data, 8);
  const crc = Exif.crc32(chunk.subarray(4, 8 + len));
  Exif.writeUint32BE(chunk, 8 + len, crc);
  return chunk;
}

function buildSyntheticPngWithMetadata() {
  const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = makePngChunk('IHDR', new Uint8Array([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
  const text = makePngChunk('tEXt', Buffer.from('Author\0Jane Doe', 'utf8'));
  const time = makePngChunk('tIME', new Uint8Array([0x07, 0xea, 12, 16, 10, 30, 0]));
  const idat = makePngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]));
  const iend = makePngChunk('IEND', new Uint8Array(0));

  const total = sig.length + ihdr.length + text.length + time.length + idat.length + iend.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const part of [sig, ihdr, text, time, idat, iend]) {
    out.set(part, pos);
    pos += part.length;
  }
  return out;
}

function buildSyntheticWebpWithMetadata() {
  const makeChunk = (fourcc, payload) => {
    const pad = payload.length % 2;
    const c = new Uint8Array(8 + payload.length + pad);
    for (let i = 0; i < 4; i++) c[i] = fourcc.charCodeAt(i);
    c[4] = payload.length & 0xff;
    c[5] = (payload.length >> 8) & 0xff;
    c[6] = (payload.length >> 16) & 0xff;
    c[7] = (payload.length >> 24) & 0xff;
    c.set(payload, 8);
    return c;
  };

  // VP8X with EXIF (0x08) and XMP (0x04) bits set
  const vp8x = makeChunk('VP8X', new Uint8Array([0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
  const vp8 = makeChunk('VP8 ', new Uint8Array([0x00, 0x01, 0x02, 0x03]));
  const exif = makeChunk('EXIF', new Uint8Array([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00]));
  const xmp = makeChunk('XMP ', Buffer.from('<x:xmpmeta><xmp:CreatorTool>Figma</xmp:CreatorTool></x:xmpmeta>', 'utf8'));

  const bodyLen = vp8x.length + vp8.length + exif.length + xmp.length;
  const out = new Uint8Array(12 + bodyLen);
  out.set(Buffer.from('RIFF', 'ascii'), 0);
  const riffSize = 4 + bodyLen;
  out[4] = riffSize & 0xff;
  out[5] = (riffSize >> 8) & 0xff;
  out[6] = (riffSize >> 16) & 0xff;
  out[7] = (riffSize >> 24) & 0xff;
  out.set(Buffer.from('WEBP', 'ascii'), 8);

  let pos = 12;
  for (const c of [vp8x, vp8, exif, xmp]) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

/* ================= RUN TESTS ================= */

console.log('\n[1] EXIF & Binary Metadata Stripper Tests');

test('JPEG: extracts Make, GPS coordinates, and COM comment', () => {
  const jpeg = buildSyntheticJpegWithExifAndGps();
  const report = Exif.inspectFile(jpeg);
  assert.equal(report.format, 'jpeg');
  assert.equal(report.hasMetadata, true);
  assert.ok(report.findings.some((f) => f.key === 'Make' && f.value === 'Nikon'));
  assert.ok(report.findings.some((f) => f.key === 'Coordinates' && f.value.includes('-6.200000')));
  assert.ok(report.findings.some((f) => f.key === 'COM' && f.value === 'Secret Camera Note'));
});

test('JPEG: strips all metadata while preserving SOI, SOF0, SOS, EOI', () => {
  const jpeg = buildSyntheticJpegWithExifAndGps();
  const stripped = Exif.stripMetadata(jpeg);
  assert.equal(stripped.format, 'jpeg');
  assert.ok(stripped.bytesRemoved > 0);
  assert.equal(stripped.data[0], 0xff);
  assert.equal(stripped.data[1], 0xd8);
  assert.equal(stripped.data[stripped.data.length - 2], 0xff);
  assert.equal(stripped.data[stripped.data.length - 1], 0xd9);

  const recheck = Exif.inspectFile(stripped.data);
  assert.equal(recheck.hasMetadata, false);
  assert.equal(recheck.findings.length, 0);
});

test('PNG: extracts tEXt Author and tIME chunk, then strips cleanly', () => {
  const png = buildSyntheticPngWithMetadata();
  const report = Exif.inspectFile(png);
  assert.equal(report.format, 'png');
  assert.ok(report.findings.some((f) => f.key === 'Author' && f.value === 'Jane Doe'));
  assert.ok(report.findings.some((f) => f.key === 'LastModified'));

  const stripped = Exif.stripMetadata(png);
  assert.ok(stripped.bytesRemoved > 0);
  const recheck = Exif.inspectFile(stripped.data);
  assert.equal(recheck.hasMetadata, false);
  assert.equal(recheck.findings.length, 0);
});

test('WebP: extracts EXIF and XMP, strips chunks, and clears VP8X flags', () => {
  const webp = buildSyntheticWebpWithMetadata();
  const report = Exif.inspectFile(webp);
  assert.equal(report.format, 'webp');
  assert.equal(report.hasMetadata, true);
  assert.ok(report.findings.some((f) => f.key === 'CreatorTool' && f.value === 'Figma'));

  const stripped = Exif.stripMetadata(webp);
  assert.ok(stripped.bytesRemoved > 0);
  // VP8X flags byte at offset 20 should have EXIF (0x08) and XMP (0x04) cleared
  assert.equal(stripped.data[20] & 0x0c, 0);

  const recheck = Exif.inspectFile(stripped.data);
  assert.equal(recheck.hasMetadata, false);
  assert.equal(recheck.findings.length, 0);
});

console.log('\n[2] Visual Redactor Engine Tests');

test('Redactor: normalizeRect clamps and orders inverted coordinates', () => {
  const r = Redactor.normalizeRect(50, 80, 10, 20, 100, 100);
  assert.deepEqual(r, { x: 10, y: 20, w: 40, h: 60 });
});

test('Redactor: RegionStore supports add, undo, redo, clear', () => {
  const store = new Redactor.RegionStore();
  assert.equal(store.add({ x: 0, y: 0, w: 10, h: 10, mode: 'blackout' }), true);
  assert.equal(store.count(), 1);
  store.undo();
  assert.equal(store.count(), 0);
  store.redo();
  assert.equal(store.count(), 1);
  store.clear();
  assert.equal(store.count(), 0);
});

test('Redactor: applyBlackout overwrites target pixels and preserves outside pixels', () => {
  const w = 10, h = 10;
  const buf = new Uint8ClampedArray(w * h * 4).fill(255);
  Redactor.applyBlackout(buf, w, h, { x: 2, y: 2, w: 3, h: 3 });

  // Inside pixel (3,3) -> black
  const inside = (3 * w + 3) * 4;
  assert.equal(buf[inside], 0);
  assert.equal(buf[inside + 1], 0);
  assert.equal(buf[inside + 2], 0);

  // Outside pixel (0,0) -> untouched white
  assert.equal(buf[0], 255);
});

test('Redactor: applyPixelate averages block pixels destructively', () => {
  const w = 8, h = 8;
  const buf = new Uint8ClampedArray(w * h * 4);
  for (let i = 0; i < w * h; i++) {
    buf[i * 4] = (i % 2 === 0) ? 200 : 100;
    buf[i * 4 + 3] = 255;
  }
  Redactor.applyPixelate(buf, w, h, { x: 0, y: 0, w: 4, h: 4 }, 4);
  // All pixels in top-left 4x4 block should now have identical averaged R value (150)
  assert.equal(buf[0], 150);
  assert.equal(buf[4], 150);
});

test('Redactor: applyBlur smooths sharp pixel edges inside region', () => {
  const w = 10, h = 10;
  const buf = new Uint8ClampedArray(w * h * 4).fill(255);
  // Set left half of region to 0
  for (let y = 0; y < 10; y++) {
    for (let x = 0; x < 5; x++) {
      const idx = (y * w + x) * 4;
      buf[idx] = 0; buf[idx + 1] = 0; buf[idx + 2] = 0;
    }
  }
  Redactor.applyBlur(buf, w, h, { x: 2, y: 2, w: 6, h: 6 }, 2);
  // Pixel at boundary (4,5) should now be blended between 0 and 255
  const edge = buf[(5 * w + 4) * 4];
  assert.ok(edge > 0 && edge < 255);
});

console.log('\n[3] Text & Log PII Anonymizer Tests');

test('Anonymizer: Luhn check validates real test cards and rejects invalid ones', () => {
  assert.equal(Anonymizer.luhnCheck('4111-1111-1111-1111'), true);
  assert.equal(Anonymizer.luhnCheck('4111-1111-1111-1112'), false);
});

test('Anonymizer: detects and maps emails, IPs, secrets, GPS, and URL tokens consistently', () => {
  const sample = [
    'user=alice@example.com ip=192.168.1.10 repeat=alice@example.com',
    'aws=AKIAIOSFODNN7EXAMPLE',
    'url=https://example.org/cb?token=secretValue123',
    'loc=-6.2088, 106.8456'
  ].join('\n');

  const res = Anonymizer.anonymize(sample, { mode: 'placeholder' });
  assert.ok(res.sanitizedText.includes('[EMAIL_1]'));
  assert.ok(!res.sanitizedText.includes('alice@example.com'));
  assert.ok(res.sanitizedText.includes('[IP_1]'));
  assert.ok(res.sanitizedText.includes('[SECRET_1]'));
  assert.ok(res.sanitizedText.includes('[URL_TOKEN_1]'));
  assert.ok(res.sanitizedText.includes('[GPS_1]'));
  // Consistent mapping: alice@example.com appears twice -> both become [EMAIL_1]
  const emailMatches = res.sanitizedText.match(/\[EMAIL_1\]/g);
  assert.equal(emailMatches.length, 2);
});

test('Anonymizer: supports block and partial masking modes', () => {
  const input = 'Contact bob@corp.io from 10.0.4.25';
  const blockRes = Anonymizer.anonymize(input, { mode: 'block' });
  assert.ok(blockRes.sanitizedText.includes('████████'));

  const partialRes = Anonymizer.anonymize(input, { mode: 'partial' });
  assert.ok(partialRes.sanitizedText.includes('b***@corp.io'));
  assert.ok(partialRes.sanitizedText.includes('10.0.***.***'));
});

console.log('\n[4] Architecture & Security Compliance Tests');

test('index.html has zero inline <style>/<script> and zero external URLs', () => {
  const htmlPath = path.join(__dirname, '..', 'index.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  assert.equal(/<style[\s>]/i.test(html), false, 'Inline <style> is forbidden');
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, 'Inline <script> is forbidden');
  assert.equal(/https?:\/\//i.test(html), false, 'External HTTP/HTTPS URLs are forbidden');
});

console.log(`\nSummary: ${passed} passed, ${failed} failed.`);
if (failed > 0) {
  process.exit(1);
}
