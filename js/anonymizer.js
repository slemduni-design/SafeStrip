/**
 * SafeStrip — Local Text, Log & Config PII / Secret Anonymizer
 * 100% client-side, deterministic regex + Luhn validation engine.
 */
(function (root) {
  'use strict';

  function luhnCheck(numStr) {
    const digits = numStr.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let alt = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = parseInt(digits[i], 10);
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  function isValidIpv4(str) {
    const parts = str.split('.');
    if (parts.length !== 4) return false;
    return parts.every((p) => {
      if (!/^\d{1,3}$/.test(p)) return false;
      const n = Number(p);
      return n >= 0 && n <= 255;
    });
  }

  const RULES = [
    {
      id: 'PRIVATE_KEY',
      label: 'Private Key Block',
      tokenPrefix: 'PRIVATE_KEY',
      severity: 'critical',
      regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g
    },
    {
      id: 'API_SECRET',
      label: 'API Key / Token / Secret',
      tokenPrefix: 'SECRET',
      severity: 'critical',
      regex: /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_live_[0-9a-zA-Z]{16,}|pk_live_[0-9a-zA-Z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g
    },
    {
      id: 'AUTH_ASSIGNMENT',
      label: 'Credential Assignment',
      tokenPrefix: 'CREDENTIAL',
      severity: 'critical',
      regex: /\b(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|client_secret)\s*[:=]\s*["']?([^\s"',;}{]{6,})["']?/gi,
      captureGroup: 1
    },
    {
      id: 'BEARER_TOKEN',
      label: 'Bearer Auth Header',
      tokenPrefix: 'TOKEN',
      severity: 'critical',
      regex: /\bBearer\s+([A-Za-z0-9\-._~+/]+=*)/g,
      captureGroup: 1
    },
    {
      id: 'URL_TOKEN',
      label: 'Sensitive URL Query Param',
      tokenPrefix: 'URL_TOKEN',
      severity: 'high',
      regex: /([?&](?:token|key|apikey|api_key|auth|sig|signature|access_token|secret)=)([^&\s#]+)/gi,
      captureGroup: 2
    },
    {
      id: 'CREDIT_CARD',
      label: 'Credit / Debit Card',
      tokenPrefix: 'CARD',
      severity: 'critical',
      regex: /\b(?:\d[ -]*?){13,19}\b/g,
      validate: (match) => luhnCheck(match)
    },
    {
      id: 'SSN',
      label: 'SSN / Tax ID',
      tokenPrefix: 'SSN',
      severity: 'critical',
      regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g
    },
    {
      id: 'EMAIL',
      label: 'Email Address',
      tokenPrefix: 'EMAIL',
      severity: 'high',
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
    },
    {
      id: 'IPV6',
      label: 'IPv6 Address',
      tokenPrefix: 'IPV6',
      severity: 'medium',
      regex: /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b/g
    },
    {
      id: 'IPV4',
      label: 'IPv4 Address',
      tokenPrefix: 'IP',
      severity: 'medium',
      regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
      validate: (match) => isValidIpv4(match)
    },
    {
      id: 'MAC_ADDRESS',
      label: 'MAC Address',
      tokenPrefix: 'MAC',
      severity: 'medium',
      regex: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g
    },
    {
      id: 'GPS_COORDS',
      label: 'GPS Coordinates',
      tokenPrefix: 'GPS',
      severity: 'high',
      regex: /(?<![\d.])(-?(?:[1-8]?\d(?:\.\d{4,})|90(?:\.0{4,})))\s*,\s*(-?(?:1[0-7]\d(?:\.\d{4,})|[1-9]?\d(?:\.\d{4,})|180(?:\.0{4,})))(?![\d.])/g
    },
    {
      id: 'PHONE',
      label: 'Phone Number',
      tokenPrefix: 'PHONE',
      severity: 'high',
      regex: /(?:(?:\+|00)[1-9]\d{0,2}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}\b/g,
      validate: (match) => {
        const digits = match.replace(/\D/g, '');
        return digits.length >= 7 && digits.length <= 15;
      }
    }
  ];

  function partialMask(value, ruleId) {
    if (ruleId === 'EMAIL') {
      const [local, domain] = value.split('@');
      const visible = local.slice(0, 1);
      return `${visible}***@${domain}`;
    }
    if (ruleId === 'IPV4') {
      const parts = value.split('.');
      return `${parts[0]}.${parts[1]}.***.***`;
    }
    if (ruleId === 'CREDIT_CARD') {
      const digits = value.replace(/\D/g, '');
      return `****-****-****-${digits.slice(-4)}`;
    }
    if (ruleId === 'PHONE') {
      const digits = value.replace(/\D/g, '');
      return `***-***-${digits.slice(-4)}`;
    }
    if (value.length <= 6) return '******';
    return `${value.slice(0, 3)}***${value.slice(-2)}`;
  }

  function collectMatches(text, enabledCategories) {
    const activeRules = enabledCategories
      ? RULES.filter((r) => enabledCategories.has(r.id))
      : RULES;

    const candidates = [];

    for (const rule of activeRules) {
      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      let m;
      while ((m = regex.exec(text)) !== null) {
        let value = m[0];
        let start = m.index;
        let end = m.index + value.length;

        if (rule.captureGroup && m[rule.captureGroup]) {
          const cap = m[rule.captureGroup];
          const innerOffset = m[0].indexOf(cap);
          if (innerOffset >= 0) {
            value = cap;
            start = m.index + innerOffset;
            end = start + cap.length;
          }
        }

        if (rule.validate && !rule.validate(value)) {
          continue;
        }

        candidates.push({
          ruleId: rule.id,
          label: rule.label,
          tokenPrefix: rule.tokenPrefix,
          severity: rule.severity,
          value,
          start,
          end
        });

        if (m[0].length === 0) regex.lastIndex++;
      }
    }

    // Sort by start ascending, then longest match descending
    candidates.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));

    // Resolve overlaps greedily
    const accepted = [];
    let lastEnd = -1;
    for (const c of candidates) {
      if (c.start >= lastEnd) {
        accepted.push(c);
        lastEnd = c.end;
      }
    }
    return accepted;
  }

  function anonymize(text, options = {}) {
    const input = typeof text === 'string' ? text : String(text || '');
    const mode = options.mode || 'placeholder'; // 'placeholder' | 'block' | 'partial'
    const enabledCategories = Array.isArray(options.categories)
      ? new Set(options.categories)
      : null;

    const matches = collectMatches(input, enabledCategories);
    const valueMap = new Map();
    const counters = {};
    const summaryByCategory = {};

    let result = '';
    let cursor = 0;

    for (const m of matches) {
      result += input.slice(cursor, m.start);

      let replacement;
      if (mode === 'block') {
        replacement = '████████';
      } else if (mode === 'partial') {
        replacement = partialMask(m.value, m.ruleId);
      } else {
        const mapKey = `${m.ruleId}::${m.value}`;
        if (!valueMap.has(mapKey)) {
          counters[m.tokenPrefix] = (counters[m.tokenPrefix] || 0) + 1;
          valueMap.set(mapKey, `[${m.tokenPrefix}_${counters[m.tokenPrefix]}]`);
        }
        replacement = valueMap.get(mapKey);
      }

      m.replacement = replacement;
      summaryByCategory[m.ruleId] = (summaryByCategory[m.ruleId] || 0) + 1;

      result += replacement;
      cursor = m.end;
    }

    result += input.slice(cursor);

    return {
      sanitizedText: result,
      findings: matches,
      totalMatches: matches.length,
      summaryByCategory
    };
  }

  function getCategories() {
    return RULES.map((r) => ({
      id: r.id,
      label: r.label,
      severity: r.severity
    }));
  }

  const api = {
    anonymize,
    getCategories,
    luhnCheck,
    isValidIpv4
  };

  root.SafeStrip = root.SafeStrip || {};
  root.SafeStrip.Anonymizer = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
