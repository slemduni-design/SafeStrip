/**
 * SafeStrip — Binary Metadata & EXIF/XMP/IPTC/PNG/WebP Inspector & Stripper
 * 100% client-side, zero-dependency ArrayBuffer/Uint8Array implementation.
 * Supports: JPEG (APP1 EXIF/XMP, APP2-APP15, COM), PNG (tEXt, zTXt, iTXt, eXIf, tIME), WebP (EXIF, XMP).
 */
(function (root) {
  'use strict';

  const EXIF_TAGS = {
    0x010e: 'ImageDescription',
    0x010f: 'Make',
    0x0110: 'Model',
    0x0112: 'Orientation',
    0x011a: 'XResolution',
    0x011b: 'YResolution',
    0x0131: 'Software',
    0x0132: 'DateTime',
    0x013b: 'Artist',
    0x8298: 'Copyright',
    0x8769: 'ExifIFDPointer',
    0x8825: 'GPSInfoIFDPointer',
    0x9003: 'DateTimeOriginal',
    0x9004: 'DateTimeDigitized',
    0x9286: 'UserComment',
    0xa430: 'CameraOwnerName',
    0xa431: 'BodySerialNumber',
    0xa432: 'LensSpecification',
    0xa433: 'LensMake',
    0xa434: 'LensModel',
    0xa435: 'LensSerialNumber'
  };

  const GPS_TAGS = {
    0x0000: 'GPSVersionID',
    0x0001: 'GPSLatitudeRef',
    0x0002: 'GPSLatitude',
    0x0003: 'GPSLongitudeRef',
    0x0004: 'GPSLongitude',
    0x0005: 'GPSAltitudeRef',
    0x0006: 'GPSAltitude',
    0x0007: 'GPSTimeStamp',
    0x001d: 'GPSDateStamp'
  };

  // Precomputed CRC32 table for PNG chunk validation & generation
  const CRC_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[n] = c >>> 0;
    }
    return table;
  })();

  function crc32(bytes) {
    let crc = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) {
      crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  function readAscii(bytes, start, length) {
    const end = Math.min(bytes.length, start + length);
    let out = '';
    for (let i = start; i < end; i++) {
      if (bytes[i] === 0) break;
      out += String.fromCharCode(bytes[i]);
    }
    return out;
  }

  function readUtf8(bytes, start, length) {
    const slice = bytes.subarray(start, Math.min(bytes.length, start + length));
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-8', { fatal: false }).decode(slice);
    }
    let out = '';
    for (let i = 0; i < slice.length; i++) {
      out += String.fromCharCode(slice[i]);
    }
    return out;
  }

  function readUint16(bytes, offset, littleEndian) {
    if (offset + 2 > bytes.length) return 0;
    return littleEndian
      ? (bytes[offset] | (bytes[offset + 1] << 8))
      : ((bytes[offset] << 8) | bytes[offset + 1]);
  }

  function readUint32(bytes, offset, littleEndian) {
    if (offset + 4 > bytes.length) return 0;
    if (littleEndian) {
      return (
        (bytes[offset]) |
        (bytes[offset + 1] << 8) |
        (bytes[offset + 2] << 16) |
        (bytes[offset + 3] << 24)
      ) >>> 0;
    }
    return (
      (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      (bytes[offset + 3])
    ) >>> 0;
  }

  function writeUint32BE(bytes, offset, value) {
    bytes[offset] = (value >>> 24) & 0xff;
    bytes[offset + 1] = (value >>> 16) & 0xff;
    bytes[offset + 2] = (value >>> 8) & 0xff;
    bytes[offset + 3] = value & 0xff;
  }

  function writeUint32LE(bytes, offset, value) {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >>> 8) & 0xff;
    bytes[offset + 2] = (value >>> 16) & 0xff;
    bytes[offset + 3] = (value >>> 24) & 0xff;
  }

  function detectFormat(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length < 12) return 'unknown';
    if (bytes[0] === 0xff && bytes[1] === 0xd8) return 'jpeg';
    if (
      bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
      bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a
    ) {
      return 'png';
    }
    if (
      bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
    ) {
      return 'webp';
    }
    return 'unknown';
  }

  function readTiffValue(tiff, type, count, valueOffset, littleEndian) {
    const typeSizes = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
    const unitSize = typeSizes[type] || 1;
    const totalBytes = count * unitSize;
    const dataOffset = totalBytes <= 4 ? valueOffset : readUint32(tiff, valueOffset, littleEndian);

    if (dataOffset < 0 || dataOffset + totalBytes > tiff.length) return null;

    if (type === 2) {
      return readAscii(tiff, dataOffset, count).trim();
    }
    if (type === 3) {
      if (count === 1) return readUint16(tiff, dataOffset, littleEndian);
      const arr = [];
      for (let i = 0; i < count; i++) arr.push(readUint16(tiff, dataOffset + i * 2, littleEndian));
      return arr;
    }
    if (type === 4) {
      if (count === 1) return readUint32(tiff, dataOffset, littleEndian);
      const arr = [];
      for (let i = 0; i < count; i++) arr.push(readUint32(tiff, dataOffset + i * 4, littleEndian));
      return arr;
    }
    if (type === 5 || type === 10) {
      const arr = [];
      for (let i = 0; i < count; i++) {
        const num = readUint32(tiff, dataOffset + i * 8, littleEndian);
        const den = readUint32(tiff, dataOffset + i * 8 + 4, littleEndian);
        arr.push(den === 0 ? 0 : num / den);
      }
      return count === 1 ? arr[0] : arr;
    }
    if (type === 1 || type === 7) {
      if (count <= 4) return Array.from(tiff.subarray(dataOffset, dataOffset + count));
      return `<${count} bytes>`;
    }
    return null;
  }

  function parseIfd(tiff, ifdOffset, littleEndian, tagMap) {
    const results = {};
    if (ifdOffset <= 0 || ifdOffset + 2 > tiff.length) return results;
    const entryCount = readUint16(tiff, ifdOffset, littleEndian);
    for (let i = 0; i < entryCount; i++) {
      const entryOffset = ifdOffset + 2 + i * 12;
      if (entryOffset + 12 > tiff.length) break;
      const tag = readUint16(tiff, entryOffset, littleEndian);
      const type = readUint16(tiff, entryOffset + 2, littleEndian);
      const count = readUint32(tiff, entryOffset + 4, littleEndian);
      const val = readTiffValue(tiff, type, count, entryOffset + 8, littleEndian);
      const name = tagMap[tag] || `Tag_0x${tag.toString(16).padStart(4, '0')}`;
      results[name] = { tag, value: val };
    }
    return results;
  }

  function dmsToDecimal(dms, ref) {
    if (!Array.isArray(dms) || dms.length < 3) return null;
    const dec = dms[0] + dms[1] / 60 + dms[2] / 3600;
    if (Number.isNaN(dec)) return null;
    return (ref === 'S' || ref === 'W') ? -dec : dec;
  }

  function parseExifTiff(tiffBytes) {
    const findings = [];
    if (tiffBytes.length < 8) return findings;
    const endianMark = String.fromCharCode(tiffBytes[0], tiffBytes[1]);
    if (endianMark !== 'II' && endianMark !== 'MM') return findings;
    const littleEndian = endianMark === 'II';
    if (readUint16(tiffBytes, 2, littleEndian) !== 42) return findings;

    const ifd0Offset = readUint32(tiffBytes, 4, littleEndian);
    const ifd0 = parseIfd(tiffBytes, ifd0Offset, littleEndian, EXIF_TAGS);

    const pushTag = (group, key, value, severity) => {
      if (value === null || value === undefined || value === '') return;
      findings.push({
        group,
        key,
        value: Array.isArray(value) ? value.join(', ') : String(value),
        severity: severity || 'warn'
      });
    };

    for (const [key, entry] of Object.entries(ifd0)) {
      if (key === 'ExifIFDPointer' || key === 'GPSInfoIFDPointer') continue;
      const sev = (key === 'Artist' || key === 'Copyright' || key === 'CameraOwnerName') ? 'high' : 'warn';
      pushTag('EXIF (IFD0)', key, entry.value, sev);
    }

    if (ifd0.ExifIFDPointer && typeof ifd0.ExifIFDPointer.value === 'number') {
      const exifIfd = parseIfd(tiffBytes, ifd0.ExifIFDPointer.value, littleEndian, EXIF_TAGS);
      for (const [key, entry] of Object.entries(exifIfd)) {
        const sev = (key === 'BodySerialNumber' || key === 'LensSerialNumber' || key === 'CameraOwnerName') ? 'high' : 'warn';
        pushTag('EXIF (SubIFD)', key, entry.value, sev);
      }
    }

    if (ifd0.GPSInfoIFDPointer && typeof ifd0.GPSInfoIFDPointer.value === 'number') {
      const gpsIfd = parseIfd(tiffBytes, ifd0.GPSInfoIFDPointer.value, littleEndian, GPS_TAGS);
      const lat = gpsIfd.GPSLatitude ? dmsToDecimal(gpsIfd.GPSLatitude.value, gpsIfd.GPSLatitudeRef?.value) : null;
      const lon = gpsIfd.GPSLongitude ? dmsToDecimal(gpsIfd.GPSLongitude.value, gpsIfd.GPSLongitudeRef?.value) : null;
      if (lat !== null && lon !== null) {
        pushTag('GPS Location', 'Coordinates', `${lat.toFixed(6)}, ${lon.toFixed(6)}`, 'critical');
      }
      for (const [key, entry] of Object.entries(gpsIfd)) {
        if (key === 'GPSLatitude' || key === 'GPSLongitude' || key === 'GPSLatitudeRef' || key === 'GPSLongitudeRef') continue;
        pushTag('GPS Location', key, entry.value, 'critical');
      }
    }

    return findings;
  }

  function parseXmpFields(xmlText) {
    const findings = [];
    const patterns = [
      { key: 'CreatorTool', regex: /<xmp:CreatorTool>([^<]+)<\/xmp:CreatorTool>/i, sev: 'warn' },
      { key: 'CreateDate', regex: /<xmp:CreateDate>([^<]+)<\/xmp:CreateDate>/i, sev: 'warn' },
      { key: 'ModifyDate', regex: /<xmp:ModifyDate>([^<]+)<\/xmp:ModifyDate>/i, sev: 'warn' },
      { key: 'Author/Creator', regex: /<dc:creator>[\s\S]*?<rdf:li[^>]*>([^<]+)<\/rdf:li>/i, sev: 'high' },
      { key: 'Description', regex: /<dc:description>[\s\S]*?<rdf:li[^>]*>([^<]+)<\/rdf:li>/i, sev: 'warn' },
      { key: 'GPSLatitude', regex: /exif:GPSLatitude="([^"]+)"/i, sev: 'critical' },
      { key: 'GPSLongitude', regex: /exif:GPSLongitude="([^"]+)"/i, sev: 'critical' }
    ];
    for (const p of patterns) {
      const m = xmlText.match(p.regex);
      if (m && m[1]) {
        findings.push({ group: 'XMP', key: p.key, value: m[1].trim(), severity: p.sev });
      }
    }
    if (findings.length === 0 && xmlText.trim().length > 0) {
      findings.push({ group: 'XMP', key: 'Raw XMP Packet', value: `${xmlText.length} bytes`, severity: 'warn' });
    }
    return findings;
  }

  function inspectJpeg(bytes) {
    const findings = [];
    const segments = [];
    let offset = 2; // Skip SOI (0xFFD8)

    while (offset < bytes.length - 1) {
      if (bytes[offset] !== 0xff) break;
      while (offset < bytes.length && bytes[offset] === 0xff) offset++;
      if (offset >= bytes.length) break;

      const marker = bytes[offset];
      offset++;

      if (marker === 0xd9 || marker === 0xda) {
        // EOI or SOS (scan data follows)
        segments.push({ marker, name: marker === 0xd9 ? 'EOI' : 'SOS' });
        break;
      }
      if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7)) continue;

      if (offset + 2 > bytes.length) break;
      const segLen = (bytes[offset] << 8) | bytes[offset + 1];
      if (segLen < 2 || offset + segLen > bytes.length) break;

      const payloadStart = offset + 2;
      const payloadLen = segLen - 2;
      const payload = bytes.subarray(payloadStart, payloadStart + payloadLen);

      if (marker === 0xe1) {
        // APP1
        if (payloadLen >= 6 && readAscii(payload, 0, 6) === 'Exif') {
          const exifFindings = parseExifTiff(payload.subarray(6));
          if (exifFindings.length > 0) {
            findings.push(...exifFindings);
          } else {
            findings.push({ group: 'EXIF', key: 'Raw EXIF Segment', value: `${payloadLen} bytes`, severity: 'warn' });
          }
        } else if (payloadLen >= 29 && readAscii(payload, 0, 29) === 'http://ns.adobe.com/xap/1.0/') {
          const xml = readUtf8(payload, 29, payloadLen - 29);
          findings.push(...parseXmpFields(xml));
        } else {
          findings.push({ group: 'APP1', key: 'Unknown APP1', value: `${payloadLen} bytes`, severity: 'warn' });
        }
      } else if (marker === 0xed) {
        findings.push({ group: 'IPTC / Photoshop', key: 'APP13 Segment', value: `${payloadLen} bytes`, severity: 'high' });
      } else if (marker === 0xfe) {
        const comment = readUtf8(payload, 0, payloadLen).trim();
        findings.push({ group: 'JPEG Comment', key: 'COM', value: comment || `${payloadLen} bytes`, severity: 'warn' });
      } else if (marker >= 0xe2 && marker <= 0xef && marker !== 0xe2) {
        findings.push({
          group: `APP${marker - 0xe0}`,
          key: 'Application Metadata',
          value: `${payloadLen} bytes`,
          severity: 'info'
        });
      }

      offset += segLen;
    }

    return { format: 'jpeg', findings, hasMetadata: findings.length > 0 };
  }

  function stripJpegMetadata(bytes, options = {}) {
    const keepIcc = Boolean(options.keepIcc);
    const out = [0xff, 0xd8];
    let offset = 2;

    while (offset < bytes.length - 1) {
      if (bytes[offset] !== 0xff) {
        // Unexpected byte; copy remainder safely
        for (let i = offset; i < bytes.length; i++) out.push(bytes[i]);
        break;
      }
      while (offset < bytes.length && bytes[offset] === 0xff) offset++;
      if (offset >= bytes.length) break;

      const marker = bytes[offset];
      offset++;

      if (marker === 0xd9) {
        out.push(0xff, 0xd9);
        break;
      }

      if (marker === 0xda) {
        // SOS: copy header + entropy-coded scan data until EOI
        out.push(0xff, 0xda);
        for (let i = offset; i < bytes.length; i++) {
          out.push(bytes[i]);
        }
        break;
      }

      if (marker >= 0xd0 && marker <= 0xd7) {
        out.push(0xff, marker);
        continue;
      }

      if (offset + 2 > bytes.length) break;
      const segLen = (bytes[offset] << 8) | bytes[offset + 1];
      if (segLen < 2 || offset + segLen > bytes.length) break;

      const isMetadataApp =
        marker === 0xe1 || // EXIF / XMP
        marker === 0xfe || // COM
        (marker >= 0xe3 && marker <= 0xef) || // APP3..APP15 (incl. APP13 IPTC)
        (marker === 0xe2 && !keepIcc);

      if (!isMetadataApp) {
        out.push(0xff, marker);
        for (let i = offset; i < offset + segLen; i++) {
          out.push(bytes[i]);
        }
      }

      offset += segLen;
    }

    return new Uint8Array(out);
  }

  function inspectPng(bytes) {
    const findings = [];
    let offset = 8; // Skip 8-byte PNG signature

    while (offset + 12 <= bytes.length) {
      const length = readUint32(bytes, offset, false);
      const type = readAscii(bytes, offset + 4, 4);
      const dataStart = offset + 8;
      if (dataStart + length + 4 > bytes.length) break;

      const data = bytes.subarray(dataStart, dataStart + length);

      if (type === 'tEXt') {
        const nullIdx = data.indexOf(0);
        const key = nullIdx >= 0 ? readAscii(data, 0, nullIdx) : 'tEXt';
        const val = nullIdx >= 0 ? readUtf8(data, nullIdx + 1, data.length - nullIdx - 1) : '';
        const sev = /author|creator|copyright|owner/i.test(key) ? 'high' : 'warn';
        findings.push({ group: 'PNG tEXt', key, value: val.slice(0, 200), severity: sev });
      } else if (type === 'iTXt') {
        const nullIdx = data.indexOf(0);
        const key = nullIdx >= 0 ? readAscii(data, 0, nullIdx) : 'iTXt';
        if (key.includes('xmp')) {
          const text = readUtf8(data, nullIdx + 1, data.length - nullIdx - 1);
          findings.push(...parseXmpFields(text));
        } else {
          findings.push({ group: 'PNG iTXt', key, value: `${length} bytes`, severity: 'warn' });
        }
      } else if (type === 'zTXt') {
        const nullIdx = data.indexOf(0);
        const key = nullIdx >= 0 ? readAscii(data, 0, nullIdx) : 'zTXt';
        findings.push({ group: 'PNG zTXt', key, value: `${length} bytes (compressed)`, severity: 'warn' });
      } else if (type === 'eXIf') {
        const exifFindings = parseExifTiff(data);
        if (exifFindings.length > 0) {
          findings.push(...exifFindings);
        } else {
          findings.push({ group: 'PNG eXIf', key: 'EXIF Chunk', value: `${length} bytes`, severity: 'warn' });
        }
      } else if (type === 'tIME' && length === 7) {
        const year = (data[0] << 8) | data[1];
        const month = String(data[2]).padStart(2, '0');
        const day = String(data[3]).padStart(2, '0');
        const hour = String(data[4]).padStart(2, '0');
        const min = String(data[5]).padStart(2, '0');
        const sec = String(data[6]).padStart(2, '0');
        findings.push({
          group: 'PNG tIME',
          key: 'LastModified',
          value: `${year}-${month}-${day} ${hour}:${min}:${sec} UTC`,
          severity: 'warn'
        });
      }

      offset += 12 + length;
      if (type === 'IEND') break;
    }

    return { format: 'png', findings, hasMetadata: findings.length > 0 };
  }

  function stripPngMetadata(bytes) {
    const metadataChunks = new Set(['tEXt', 'zTXt', 'iTXt', 'eXIf', 'tIME']);
    const chunks = [bytes.subarray(0, 8)];
    let offset = 8;

    while (offset + 12 <= bytes.length) {
      const length = readUint32(bytes, offset, false);
      const type = readAscii(bytes, offset + 4, 4);
      const totalChunkLen = 12 + length;
      if (offset + totalChunkLen > bytes.length) break;

      if (!metadataChunks.has(type)) {
        chunks.push(bytes.subarray(offset, offset + totalChunkLen));
      }

      offset += totalChunkLen;
      if (type === 'IEND') break;
    }

    const totalLen = chunks.reduce((acc, c) => acc + c.length, 0);
    const out = new Uint8Array(totalLen);
    let pos = 0;
    for (const chunk of chunks) {
      out.set(chunk, pos);
      pos += chunk.length;
    }
    return out;
  }

  function inspectWebp(bytes) {
    const findings = [];
    let offset = 12; // Skip RIFF + size + WEBP

    while (offset + 8 <= bytes.length) {
      const fourcc = readAscii(bytes, offset, 4);
      const size = readUint32(bytes, offset + 4, true);
      const paddedSize = size + (size % 2);
      const payloadStart = offset + 8;
      if (payloadStart + size > bytes.length) break;

      const payload = bytes.subarray(payloadStart, payloadStart + size);
      if (fourcc === 'EXIF') {
        const exifFindings = parseExifTiff(payload);
        if (exifFindings.length > 0) {
          findings.push(...exifFindings);
        } else {
          findings.push({ group: 'WebP EXIF', key: 'EXIF Chunk', value: `${size} bytes`, severity: 'warn' });
        }
      } else if (fourcc === 'XMP ') {
        const xml = readUtf8(payload, 0, size);
        findings.push(...parseXmpFields(xml));
      }

      offset += 8 + paddedSize;
    }

    return { format: 'webp', findings, hasMetadata: findings.length > 0 };
  }

  function stripWebpMetadata(bytes) {
    const keptChunks = [];
    let offset = 12;

    while (offset + 8 <= bytes.length) {
      const fourcc = readAscii(bytes, offset, 4);
      const size = readUint32(bytes, offset + 4, true);
      const paddedSize = size + (size % 2);
      const totalChunkLen = 8 + paddedSize;
      if (offset + 8 + size > bytes.length) break;

      if (fourcc !== 'EXIF' && fourcc !== 'XMP ') {
        const chunkCopy = new Uint8Array(Math.min(totalChunkLen, bytes.length - offset));
        chunkCopy.set(bytes.subarray(offset, offset + chunkCopy.length));
        if (fourcc === 'VP8X' && chunkCopy.length >= 12) {
          // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) feature flags
          chunkCopy[8] = chunkCopy[8] & ~(0x08 | 0x04);
        }
        keptChunks.push(chunkCopy);
      }

      offset += totalChunkLen;
    }

    const bodySize = keptChunks.reduce((acc, c) => acc + c.length, 0);
    const out = new Uint8Array(12 + bodySize);
    out.set(bytes.subarray(0, 12), 0); // RIFF .... WEBP
    writeUint32LE(out, 4, 4 + bodySize);
    let pos = 12;
    for (const c of keptChunks) {
      out.set(c, pos);
      pos += c.length;
    }
    return out;
  }

  function inspectFile(arrayBufferOrUint8) {
    const bytes = arrayBufferOrUint8 instanceof Uint8Array
      ? arrayBufferOrUint8
      : new Uint8Array(arrayBufferOrUint8);
    const format = detectFormat(bytes);
    if (format === 'jpeg') return { ...inspectJpeg(bytes), byteLength: bytes.length };
    if (format === 'png') return { ...inspectPng(bytes), byteLength: bytes.length };
    if (format === 'webp') return { ...inspectWebp(bytes), byteLength: bytes.length };
    return {
      format: 'unknown',
      findings: [],
      hasMetadata: false,
      byteLength: bytes.length,
      error: 'Unsupported binary format. Supported: JPEG, PNG, WebP.'
    };
  }

  function stripMetadata(arrayBufferOrUint8, options = {}) {
    const bytes = arrayBufferOrUint8 instanceof Uint8Array
      ? arrayBufferOrUint8
      : new Uint8Array(arrayBufferOrUint8);
    const format = detectFormat(bytes);

    let stripped;
    if (format === 'jpeg') stripped = stripJpegMetadata(bytes, options);
    else if (format === 'png') stripped = stripPngMetadata(bytes);
    else if (format === 'webp') stripped = stripWebpMetadata(bytes);
    else throw new Error('Unsupported format for binary metadata stripping.');

    return {
      format,
      originalBytes: bytes.length,
      sanitizedBytes: stripped.length,
      bytesRemoved: Math.max(0, bytes.length - stripped.length),
      data: stripped
    };
  }

  const api = {
    detectFormat,
    inspectFile,
    stripMetadata,
    crc32,
    writeUint32BE
  };

  root.SafeStrip = root.SafeStrip || {};
  root.SafeStrip.Exif = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
