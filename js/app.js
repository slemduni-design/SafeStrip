/**
 * SafeStrip — Application Controller
 * Coordinates Metadata Stripper, Visual Redactor, and Text/Log Anonymizer.
 */
(function (root) {
  'use strict';

  const { Exif, Redactor, Anonymizer } = root.SafeStrip || {};

  const state = {
    sanitizedCount: 0,
    queue: [],
    selectedId: null,
    redactor: null,
    redactorFilename: 'redacted-image.png',
    activeCategories: new Set(Anonymizer.getCategories().map((c) => c.id))
  };

  function $(id) {
    return document.getElementById(id);
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function logAudit(message) {
    const el = $('audit-latest');
    if (el) {
      const ts = new Date().toLocaleTimeString([], { hour12: false });
      el.textContent = `[${ts}] ${message}`;
    }
  }

  function incrementSanitized(count = 1) {
    state.sanitizedCount += count;
    const el = $('session-stat');
    if (el) {
      el.textContent = `${state.sanitizedCount} ${state.sanitizedCount === 1 ? 'item' : 'items'} sanitized`;
    }
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  function buildSafeFilename(originalName, suffix, extOverride) {
    const dotIdx = originalName.lastIndexOf('.');
    const base = dotIdx > 0 ? originalName.slice(0, dotIdx) : originalName;
    const ext = extOverride || (dotIdx > 0 ? originalName.slice(dotIdx + 1) : 'png');
    return `${base}-${suffix}.${ext}`;
  }

  /* ================= TAB NAVIGATION ================= */
  function initTabs() {
    const tabs = document.querySelectorAll('.mode-tab');
    const panels = document.querySelectorAll('.tool-panel');

    tabs.forEach((tab) => {
      tab.addEventListener('click', () => {
        const target = tab.dataset.tab;
        tabs.forEach((t) => {
          const active = t === tab;
          t.classList.toggle('is-active', active);
          t.setAttribute('aria-selected', String(active));
        });
        panels.forEach((p) => {
          const active = p.id === `panel-${target}`;
          p.classList.toggle('is-active', active);
          p.hidden = !active;
        });
      });
    });
  }

  /* ================= METADATA STRIPPER ================= */
  async function handleMetadataFiles(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    for (const file of files) {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      const report = Exif.inspectFile(bytes);
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

      state.queue.push({
        id,
        file,
        bytes,
        report,
        sanitized: false,
        bytesRemoved: 0
      });

      if (!state.selectedId) {
        state.selectedId = id;
      }
    }

    renderQueue();
    renderInspector();
    logAudit(`Loaded ${files.length} image(s) into local memory for binary inspection.`);
  }

  function renderQueue() {
    const list = $('meta-file-list');
    const stripBtn = $('meta-strip-all-btn');
    const clearBtn = $('meta-clear-btn');

    list.innerHTML = '';
    const hasItems = state.queue.length > 0;
    stripBtn.disabled = !hasItems;
    clearBtn.disabled = !hasItems;

    if (!hasItems) {
      const empty = document.createElement('li');
      empty.className = 'empty-state';
      empty.textContent = 'No images queued yet.';
      list.appendChild(empty);
      return;
    }

    for (const item of state.queue) {
      const li = document.createElement('li');
      li.className = `file-item${item.id === state.selectedId ? ' is-selected' : ''}`;

      const metaDiv = document.createElement('div');
      metaDiv.className = 'file-meta';

      const nameEl = document.createElement('div');
      nameEl.className = 'file-name';
      nameEl.textContent = item.file.name;

      const subEl = document.createElement('div');
      subEl.className = 'file-sub';
      const fmt = item.report.format.toUpperCase();
      const count = item.report.findings.length;
      subEl.textContent = `${fmt} · ${formatBytes(item.bytes.length)} · ${count} tag(s)`;

      metaDiv.appendChild(nameEl);
      metaDiv.appendChild(subEl);

      const actionBtn = document.createElement('button');
      actionBtn.type = 'button';
      actionBtn.className = item.sanitized ? 'btn btn-safe' : 'btn btn-primary';
      actionBtn.textContent = item.sanitized ? 'Download Again' : 'Sanitize';
      actionBtn.disabled = item.report.format === 'unknown';
      actionBtn.addEventListener('click', async (e) => {
        e.stopPropagation();
        await sanitizeQueueItem(item);
      });

      li.appendChild(metaDiv);
      li.appendChild(actionBtn);
      li.addEventListener('click', () => {
        state.selectedId = item.id;
        renderQueue();
        renderInspector();
      });

      list.appendChild(li);
    }
  }

  function renderInspector() {
    const tbody = $('meta-findings-body');
    const badge = $('meta-inspector-badge');
    tbody.innerHTML = '';

    const item = state.queue.find((q) => q.id === state.selectedId);
    if (!item) {
      badge.textContent = 'Waiting for file';
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.className = 'empty-cell';
      td.textContent = 'Select a file from the queue to inspect EXIF, GPS, XMP, IPTC, and PNG chunks.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const { report } = item;
    if (report.error) {
      badge.textContent = 'Unsupported format';
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.className = 'empty-cell';
      td.textContent = report.error;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    if (report.findings.length === 0) {
      badge.textContent = `${report.format.toUpperCase()} · Clean (0 tags)`;
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.className = 'empty-cell';
      td.textContent = 'No EXIF, GPS, XMP, IPTC, or text metadata chunks detected in this file.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    badge.textContent = `${report.format.toUpperCase()} · ${report.findings.length} tag(s) found`;

    for (const f of report.findings) {
      const tr = document.createElement('tr');

      const tdSev = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = `sev-pill sev-${f.severity}`;
      pill.textContent = f.severity.toUpperCase();
      tdSev.appendChild(pill);

      const tdGroup = document.createElement('td');
      tdGroup.textContent = f.group;

      const tdKey = document.createElement('td');
      tdKey.className = 'mono-val';
      tdKey.textContent = f.key;

      const tdVal = document.createElement('td');
      tdVal.className = 'mono-val';
      tdVal.textContent = f.value;

      tr.appendChild(tdSev);
      tr.appendChild(tdGroup);
      tr.appendChild(tdKey);
      tr.appendChild(tdVal);
      tbody.appendChild(tr);
    }
  }

  function deepWashImage(file, format) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      const url = URL.createObjectURL(file);
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth;
        canvas.height = img.naturalHeight;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0);
        URL.revokeObjectURL(url);
        const mime = format === 'jpeg' ? 'image/jpeg' : format === 'webp' ? 'image/webp' : 'image/png';
        canvas.toBlob((blob) => {
          if (blob) resolve(blob);
          else reject(new Error('Canvas re-encode failed.'));
        }, mime, 0.94);
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        reject(new Error('Could not decode image for pixel wash.'));
      };
      img.src = url;
    });
  }

  async function sanitizeQueueItem(item) {
    if (item.report.format === 'unknown') return;
    const keepIcc = $('meta-keep-icc').checked;
    const deepWash = $('meta-deep-wash').checked;

    let outBlob;
    let removedBytes = 0;

    if (deepWash) {
      outBlob = await deepWashImage(item.file, item.report.format);
      removedBytes = Math.max(0, item.bytes.length - outBlob.size);
    } else {
      const result = Exif.stripMetadata(item.bytes, { keepIcc });
      const mime = `image/${result.format}`;
      outBlob = new Blob([result.data], { type: mime });
      removedBytes = result.bytesRemoved;
    }

    const outName = buildSafeFilename(item.file.name, 'clean');
    triggerDownload(outBlob, outName);

    if (!item.sanitized) {
      item.sanitized = true;
      incrementSanitized(1);
    }
    item.bytesRemoved = removedBytes;
    renderQueue();
    logAudit(`Sanitized ${item.file.name} (${formatBytes(removedBytes)} metadata removed) -> ${outName}`);
  }

  function initMetadataPanel() {
    const dropzone = $('meta-dropzone');
    const fileInput = $('meta-file-input');
    const browseBtn = $('meta-browse-btn');
    const stripAllBtn = $('meta-strip-all-btn');
    const clearBtn = $('meta-clear-btn');

    browseBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      fileInput.click();
    });

    dropzone.addEventListener('click', () => fileInput.click());
    dropzone.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        fileInput.click();
      }
    });

    fileInput.addEventListener('change', (e) => {
      handleMetadataFiles(e.target.files);
      fileInput.value = '';
    });

    ['dragenter', 'dragover'].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add('is-dragover');
      });
    });

    ['dragleave', 'drop'].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove('is-dragover');
      });
    });

    dropzone.addEventListener('drop', (e) => {
      handleMetadataFiles(e.dataTransfer.files);
    });

    stripAllBtn.addEventListener('click', async () => {
      for (const item of state.queue) {
        if (item.report.format !== 'unknown') {
          await sanitizeQueueItem(item);
        }
      }
    });

    clearBtn.addEventListener('click', () => {
      state.queue = [];
      state.selectedId = null;
      renderQueue();
      renderInspector();
      logAudit('Cleared image queue.');
    });
  }

  /* ================= VISUAL REDACTOR ================= */
  function loadRedactorFile(file) {
    if (!file) return;
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      state.redactorFilename = file.name;
      $('redactor-placeholder').hidden = true;
      $('redactor-canvas').hidden = false;
      state.redactor.loadImage(img);
      logAudit(`Loaded ${file.name} (${img.naturalWidth}x${img.naturalHeight}) into Visual Redactor.`);
    };
    img.src = url;
  }

  function initRedactorPanel() {
    const canvas = $('redactor-canvas');
    const fileInput = $('redactor-file-input');
    const openBtn = $('redactor-open-btn');
    const undoBtn = $('redactor-undo-btn');
    const redoBtn = $('redactor-redo-btn');
    const clearBtn = $('redactor-clear-btn');
    const exportBtn = $('redactor-export-btn');
    const intensitySlider = $('redactor-intensity');
    const intensityVal = $('redactor-intensity-val');
    const stage = $('redactor-stage');

    state.redactor = new Redactor.RedactorCanvas(canvas, (status) => {
      undoBtn.disabled = !status.canUndo;
      redoBtn.disabled = !status.canRedo;
      clearBtn.disabled = !status.canUndo;
      exportBtn.disabled = !status.hasImage;
      $('redactor-status-text').textContent = status.hasImage
        ? `${status.width}x${status.height}px · ${status.regionCount} redacted region(s)`
        : 'No image loaded';
    });

    openBtn.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', (e) => {
      loadRedactorFile(e.target.files[0]);
      fileInput.value = '';
    });

    stage.addEventListener('dragover', (e) => e.preventDefault());
    stage.addEventListener('drop', (e) => {
      e.preventDefault();
      if (e.dataTransfer.files[0]) loadRedactorFile(e.dataTransfer.files[0]);
    });

    document.querySelectorAll('[data-redaction-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('[data-redaction-mode]').forEach((b) => b.classList.remove('is-active'));
        btn.classList.add('is-active');
        state.redactor.setMode(btn.dataset.redactionMode);
      });
    });

    intensitySlider.addEventListener('input', () => {
      intensityVal.textContent = intensitySlider.value;
      state.redactor.setIntensity(intensitySlider.value);
    });

    undoBtn.addEventListener('click', () => state.redactor.undo());
    redoBtn.addEventListener('click', () => state.redactor.redo());
    clearBtn.addEventListener('click', () => state.redactor.clear());

    exportBtn.addEventListener('click', async () => {
      const mime = $('redactor-export-format').value;
      const ext = mime === 'image/jpeg' ? 'jpg' : mime === 'image/webp' ? 'webp' : 'png';
      const blob = await state.redactor.bakeToBlob(mime, 0.92);
      const outName = buildSafeFilename(state.redactorFilename, 'redacted', ext);
      triggerDownload(blob, outName);
      incrementSanitized(1);
      logAudit(`Baked ${state.redactor.store.count()} visual redaction(s) -> ${outName}`);
    });

    document.addEventListener('keydown', (e) => {
      const redactorActive = $('panel-redactor').classList.contains('is-active');
      if (!redactorActive) return;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'z') {
        e.preventDefault();
        if (e.shiftKey) state.redactor.redo();
        else state.redactor.undo();
      }
    });
  }

  /* ================= TEXT & LOG ANONYMIZER ================= */
  function renderCategoryBar() {
    const bar = $('anon-category-bar');
    bar.innerHTML = '';
    for (const cat of Anonymizer.getCategories()) {
      const label = document.createElement('label');
      label.className = 'cat-chip';

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = state.activeCategories.has(cat.id);
      cb.addEventListener('change', () => {
        if (cb.checked) state.activeCategories.add(cat.id);
        else state.activeCategories.delete(cat.id);
      });

      const span = document.createElement('span');
      span.textContent = cat.label;

      label.appendChild(cb);
      label.appendChild(span);
      bar.appendChild(label);
    }
  }

  function runAnonymizer() {
    const input = $('anon-input').value;
    const mode = $('anon-mode-select').value;
    const result = Anonymizer.anonymize(input, {
      mode,
      categories: Array.from(state.activeCategories)
    });

    $('anon-output').value = result.sanitizedText;
    $('anon-match-count').textContent = `${result.totalMatches} match(es) redacted`;
    $('anon-copy-btn').disabled = result.sanitizedText.length === 0;
    $('anon-download-btn').disabled = result.sanitizedText.length === 0;

    if (result.totalMatches > 0) {
      incrementSanitized(1);
    }
    logAudit(`Anonymized text (${result.totalMatches} PII/secret match(es) masked in ${mode} mode).`);
  }

  function initAnonymizerPanel() {
    renderCategoryBar();

    const inputEl = $('anon-input');
    const fileInput = $('anon-file-input');

    inputEl.addEventListener('input', () => {
      $('anon-input-len').textContent = `${inputEl.value.length} chars`;
    });

    $('anon-load-file-btn').addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      inputEl.value = await file.text();
      $('anon-input-len').textContent = `${inputEl.value.length} chars`;
      runAnonymizer();
      fileInput.value = '';
    });

    $('anon-sample-btn').addEventListener('click', () => {
      inputEl.value = [
        '2026-12-16T11:04:12Z INFO auth: login user=elena.vance@example.org ip=203.0.113.42',
        '2026-12-16T11:04:14Z DEBUG aws: using key AKIAIOSFODNN7EXAMPLE',
        '2026-12-16T11:04:15Z WARN webhook: https://api.example.org/hook?token=s3cr3tTok3n99',
        '2026-12-16T11:04:18Z INFO support: callback +1-415-555-0199 from -6.2088, 106.8456'
      ].join('\n');
      $('anon-input-len').textContent = `${inputEl.value.length} chars`;
      runAnonymizer();
    });

    $('anon-run-btn').addEventListener('click', runAnonymizer);

    $('anon-copy-btn').addEventListener('click', async () => {
      const text = $('anon-output').value;
      if (!text) return;
      await navigator.clipboard.writeText(text);
      logAudit('Copied sanitized text to local clipboard.');
    });

    $('anon-download-btn').addEventListener('click', () => {
      const text = $('anon-output').value;
      if (!text) return;
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      triggerDownload(blob, 'sanitized-output.txt');
      logAudit('Downloaded sanitized-output.txt.');
    });
  }

  /* ================= BOOTSTRAP ================= */
  document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initMetadataPanel();
    initRedactorPanel();
    initAnonymizerPanel();
    logAudit('SafeStrip initialized. Zero-network sandbox active.');
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
