/**
 * SafeStrip — Visual Canvas Redaction Engine
 * 100% client-side, irreversible pixel-level blackout, pixelate, and blur redaction.
 * Pure pixel operations are decoupled from DOM for deterministic unit testing.
 */
(function (root) {
  'use strict';

  function normalizeRect(x1, y1, x2, y2, maxW, maxH) {
    const left = Math.max(0, Math.min(Math.round(x1), Math.round(x2)));
    const top = Math.max(0, Math.min(Math.round(y1), Math.round(y2)));
    const right = Math.min(maxW, Math.max(Math.round(x1), Math.round(x2)));
    const bottom = Math.min(maxH, Math.max(Math.round(y1), Math.round(y2)));
    return {
      x: left,
      y: top,
      w: Math.max(0, right - left),
      h: Math.max(0, bottom - top)
    };
  }

  /**
   * Irreversible solid blackout on RGBA pixel buffer.
   */
  function applyBlackout(data, width, height, rect, color = [0, 0, 0]) {
    const r = normalizeRect(rect.x, rect.y, rect.x + rect.w, rect.y + rect.h, width, height);
    for (let y = r.y; y < r.y + r.h; y++) {
      for (let x = r.x; x < r.x + r.w; x++) {
        const idx = (y * width + x) * 4;
        data[idx] = color[0];
        data[idx + 1] = color[1];
        data[idx + 2] = color[2];
        data[idx + 3] = 255;
      }
    }
    return data;
  }

  /**
   * Irreversible mosaic pixelation by averaging each block's RGBA channels.
   */
  function applyPixelate(data, width, height, rect, blockSize = 14) {
    const size = Math.max(4, Math.round(blockSize));
    const r = normalizeRect(rect.x, rect.y, rect.x + rect.w, rect.y + rect.h, width, height);

    for (let by = r.y; by < r.y + r.h; by += size) {
      for (let bx = r.x; bx < r.x + r.w; bx += size) {
        const bw = Math.min(size, r.x + r.w - bx);
        const bh = Math.min(size, r.y + r.h - by);
        let sumR = 0, sumG = 0, sumB = 0, sumA = 0, count = 0;

        for (let py = by; py < by + bh; py++) {
          for (let px = bx; px < bx + bw; px++) {
            const idx = (py * width + px) * 4;
            sumR += data[idx];
            sumG += data[idx + 1];
            sumB += data[idx + 2];
            sumA += data[idx + 3];
            count++;
          }
        }

        if (count === 0) continue;
        const avgR = Math.round(sumR / count);
        const avgG = Math.round(sumG / count);
        const avgB = Math.round(sumB / count);
        const avgA = Math.round(sumA / count);

        for (let py = by; py < by + bh; py++) {
          for (let px = bx; px < bx + bw; px++) {
            const idx = (py * width + px) * 4;
            data[idx] = avgR;
            data[idx + 1] = avgG;
            data[idx + 2] = avgB;
            data[idx + 3] = avgA;
          }
        }
      }
    }
    return data;
  }

  /**
   * Irreversible multi-pass box blur on RGBA pixel buffer region.
   */
  function applyBlur(data, width, height, rect, radius = 10) {
    const rad = Math.max(2, Math.min(32, Math.round(radius)));
    const r = normalizeRect(rect.x, rect.y, rect.x + rect.w, rect.y + rect.h, width, height);
    if (r.w === 0 || r.h === 0) return data;

    const regionW = r.w;
    const regionH = r.h;
    const temp = new Uint8ClampedArray(regionW * regionH * 4);

    // Copy region
    for (let y = 0; y < regionH; y++) {
      const srcOffset = ((r.y + y) * width + r.x) * 4;
      temp.set(data.subarray(srcOffset, srcOffset + regionW * 4), y * regionW * 4);
    }

    const passBuf = new Uint8ClampedArray(temp.length);

    // 2 passes of separable box blur for smooth Gaussian approximation
    for (let pass = 0; pass < 2; pass++) {
      // Horizontal
      for (let y = 0; y < regionH; y++) {
        for (let x = 0; x < regionW; x++) {
          let sr = 0, sg = 0, sb = 0, sa = 0, cnt = 0;
          const xMin = Math.max(0, x - rad);
          const xMax = Math.min(regionW - 1, x + rad);
          for (let kx = xMin; kx <= xMax; kx++) {
            const idx = (y * regionW + kx) * 4;
            sr += temp[idx];
            sg += temp[idx + 1];
            sb += temp[idx + 2];
            sa += temp[idx + 3];
            cnt++;
          }
          const outIdx = (y * regionW + x) * 4;
          passBuf[outIdx] = Math.round(sr / cnt);
          passBuf[outIdx + 1] = Math.round(sg / cnt);
          passBuf[outIdx + 2] = Math.round(sb / cnt);
          passBuf[outIdx + 3] = Math.round(sa / cnt);
        }
      }
      // Vertical
      for (let y = 0; y < regionH; y++) {
        for (let x = 0; x < regionW; x++) {
          let sr = 0, sg = 0, sb = 0, sa = 0, cnt = 0;
          const yMin = Math.max(0, y - rad);
          const yMax = Math.min(regionH - 1, y + rad);
          for (let ky = yMin; ky <= yMax; ky++) {
            const idx = (ky * regionW + x) * 4;
            sr += passBuf[idx];
            sg += passBuf[idx + 1];
            sb += passBuf[idx + 2];
            sa += passBuf[idx + 3];
            cnt++;
          }
          const outIdx = (y * regionW + x) * 4;
          temp[outIdx] = Math.round(sr / cnt);
          temp[outIdx + 1] = Math.round(sg / cnt);
          temp[outIdx + 2] = Math.round(sb / cnt);
          temp[outIdx + 3] = Math.round(sa / cnt);
        }
      }
    }

    // Write back
    for (let y = 0; y < regionH; y++) {
      const dstOffset = ((r.y + y) * width + r.x) * 4;
      data.set(temp.subarray(y * regionW * 4, (y + 1) * regionW * 4), dstOffset);
    }

    return data;
  }

  function applyRegionsToBuffer(data, width, height, regions) {
    for (const reg of regions) {
      if (reg.mode === 'blackout') {
        applyBlackout(data, width, height, reg);
      } else if (reg.mode === 'pixelate') {
        applyPixelate(data, width, height, reg, reg.intensity || 14);
      } else if (reg.mode === 'blur') {
        applyBlur(data, width, height, reg, reg.intensity || 10);
      }
    }
    return data;
  }

  class RegionStore {
    constructor() {
      this.regions = [];
      this.redoStack = [];
    }

    add(region) {
      if (!region || region.w < 2 || region.h < 2) return false;
      this.regions.push({ ...region });
      this.redoStack = [];
      return true;
    }

    undo() {
      if (this.regions.length === 0) return null;
      const popped = this.regions.pop();
      this.redoStack.push(popped);
      return popped;
    }

    redo() {
      if (this.redoStack.length === 0) return null;
      const restored = this.redoStack.pop();
      this.regions.push(restored);
      return restored;
    }

    clear() {
      this.regions = [];
      this.redoStack = [];
    }

    count() {
      return this.regions.length;
    }
  }

  class RedactorCanvas {
    constructor(canvas, onChange) {
      this.canvas = canvas;
      this.ctx = canvas ? canvas.getContext('2d', { willReadFrequently: true }) : null;
      this.onChange = typeof onChange === 'function' ? onChange : () => {};
      this.store = new RegionStore();
      this.mode = 'blackout';
      this.intensity = 16;
      this.image = null;
      this.baseImageData = null;
      this.isDrawing = false;
      this.startPt = null;
      this.currentPt = null;
      this._bindEvents();
    }

    _bindEvents() {
      if (!this.canvas) return;
      const getCoords = (e) => {
        const rect = this.canvas.getBoundingClientRect();
        const scaleX = this.canvas.width / (rect.width || 1);
        const scaleY = this.canvas.height / (rect.height || 1);
        return {
          x: (e.clientX - rect.left) * scaleX,
          y: (e.clientY - rect.top) * scaleY
        };
      };

      this.canvas.addEventListener('pointerdown', (e) => {
        if (!this.image) return;
        this.canvas.setPointerCapture(e.pointerId);
        this.isDrawing = true;
        this.startPt = getCoords(e);
        this.currentPt = this.startPt;
      });

      this.canvas.addEventListener('pointermove', (e) => {
        if (!this.isDrawing || !this.image) return;
        this.currentPt = getCoords(e);
        this.render();
      });

      const finishDraw = () => {
        if (!this.isDrawing || !this.image) return;
        this.isDrawing = false;
        const r = normalizeRect(
          this.startPt.x, this.startPt.y,
          this.currentPt.x, this.currentPt.y,
          this.canvas.width, this.canvas.height
        );
        if (r.w >= 4 && r.h >= 4) {
          this.store.add({
            ...r,
            mode: this.mode,
            intensity: this.intensity
          });
        }
        this.startPt = null;
        this.currentPt = null;
        this.render();
        this.onChange(this.getStatus());
      };

      this.canvas.addEventListener('pointerup', finishDraw);
      this.canvas.addEventListener('pointercancel', finishDraw);
    }

    loadImage(img) {
      this.image = img;
      this.store.clear();
      this.canvas.width = img.naturalWidth || img.width;
      this.canvas.height = img.naturalHeight || img.height;
      this.ctx.drawImage(img, 0, 0);
      this.baseImageData = this.ctx.getImageData(0, 0, this.canvas.width, this.canvas.height);
      this.render();
      this.onChange(this.getStatus());
    }

    setMode(mode) {
      this.mode = mode;
    }

    setIntensity(val) {
      this.intensity = Number(val) || 16;
    }

    undo() {
      const res = this.store.undo();
      if (res) {
        this.render();
        this.onChange(this.getStatus());
      }
      return Boolean(res);
    }

    redo() {
      const res = this.store.redo();
      if (res) {
        this.render();
        this.onChange(this.getStatus());
      }
      return Boolean(res);
    }

    clear() {
      this.store.clear();
      this.render();
      this.onChange(this.getStatus());
    }

    getStatus() {
      return {
        hasImage: Boolean(this.image),
        width: this.canvas ? this.canvas.width : 0,
        height: this.canvas ? this.canvas.height : 0,
        regionCount: this.store.count(),
        canUndo: this.store.regions.length > 0,
        canRedo: this.store.redoStack.length > 0
      };
    }

    render() {
      if (!this.ctx || !this.baseImageData) return;
      const copy = new ImageData(
        new Uint8ClampedArray(this.baseImageData.data),
        this.baseImageData.width,
        this.baseImageData.height
      );
      applyRegionsToBuffer(copy.data, copy.width, copy.height, this.store.regions);
      this.ctx.putImageData(copy, 0, 0);

      // Draw live selection marquee while dragging
      if (this.isDrawing && this.startPt && this.currentPt) {
        const r = normalizeRect(
          this.startPt.x, this.startPt.y,
          this.currentPt.x, this.currentPt.y,
          this.canvas.width, this.canvas.height
        );
        this.ctx.save();
        this.ctx.strokeStyle = '#1D4ED8';
        this.ctx.lineWidth = Math.max(2, this.canvas.width / 400);
        this.ctx.setLineDash([6, 4]);
        this.ctx.fillStyle = 'rgba(29, 78, 216, 0.14)';
        this.ctx.fillRect(r.x, r.y, r.w, r.h);
        this.ctx.strokeRect(r.x, r.y, r.w, r.h);
        this.ctx.restore();
      }
    }

    /**
     * Permanently bakes all redactions onto a clean offscreen canvas and exports
     * as a fresh image Blob with zero metadata.
     */
    bakeToBlob(mimeType = 'image/png', quality = 0.92) {
      return new Promise((resolve, reject) => {
        if (!this.baseImageData) {
          reject(new Error('No image loaded for redaction.'));
          return;
        }
        const offscreen = document.createElement('canvas');
        offscreen.width = this.baseImageData.width;
        offscreen.height = this.baseImageData.height;
        const octx = offscreen.getContext('2d');
        const copy = new ImageData(
          new Uint8ClampedArray(this.baseImageData.data),
          this.baseImageData.width,
          this.baseImageData.height
        );
        applyRegionsToBuffer(copy.data, copy.width, copy.height, this.store.regions);
        octx.putImageData(copy, 0, 0);
        offscreen.toBlob((blob) => {
          if (blob) resolve(blob);
          else reject(new Error('Failed to export redacted image.'));
        }, mimeType, quality);
      });
    }
  }

  const api = {
    normalizeRect,
    applyBlackout,
    applyPixelate,
    applyBlur,
    applyRegionsToBuffer,
    RegionStore,
    RedactorCanvas
  };

  root.SafeStrip = root.SafeStrip || {};
  root.SafeStrip.Redactor = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
