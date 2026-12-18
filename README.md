# SafeStrip — Local-First Privacy & File Sanitizer

SafeStrip is a 100% client-side, zero-dependency, open-source privacy utility for stripping hidden metadata from images, irreversibly redacting sensitive visual regions, and anonymizing PII and secrets in logs and configuration files.

## Security & Privacy Model

- **Zero Network Calls:** Enforced via strict Content Security Policy (`connect-src 'none'; script-src 'self'; style-src 'self'`). No analytics, no CDNs, no external fonts, and no server uploads.
- **Lossless Binary Metadata Stripping:** Parses and reconstructs JPEG, PNG, and WebP containers directly in `Uint8Array` memory without re-compressing image pixels (with an optional Deep Pixel Wash mode via HTML5 Canvas).
- **Destructive Visual Redaction:** Blackout, mosaic pixelation, and multi-pass blur overwrite underlying `ImageData` pixel buffers and bake into a fresh canvas export with zero metadata or reversible layers.
- **Deterministic PII & Secret Anonymizer:** Uses Luhn-validated credit card detection, regex rules for API keys/JWTs/private keys/IPs/emails/GPS coordinates, and consistent session token mapping (`[EMAIL_1]`).

## Project Structure

```text
SafeStrip/
├── index.html               # Semantic HTML5 shell (no inline CSS/JS)
├── css/
│   └── style.css            # Laboratory-precision stylesheet
├── js/
│   ├── exif.js              # JPEG/PNG/WebP binary inspector & stripper
│   ├── redactor.js          # Canvas pixel-level redaction engine
│   ├── anonymizer.js        # Text & log PII/secret detector & masker
│   └── app.js               # Decoupled UI controller
├── tests/
│   └── test-suite.js        # Zero-dependency Node.js test suite
├── .github/
│   └── workflows/
│       └── test.yml         # CI test workflow
├── README.md
└── LICENSE
```

## Usage

Open `index.html` directly in any modern browser (works over `file://` or any static HTTP server).

## Running Tests

Requires Node.js 18+:

```bash
node tests/test-suite.js
```

## License

MIT License. See [LICENSE](LICENSE).
