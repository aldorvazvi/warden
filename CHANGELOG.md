# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned (v1.1.0)
- Static BitTorrent (`.torrent`) manifest analyzer (Bencode parser, v1/v2 support, path traversal / symlink / disguised executable detection).

## [1.0.0] - 2026-12-21

### Added
- **Core CLI & Forensic Engine:** Deterministic, offline-first static scanner in C++20 with `GREEN` (`0`), `YELLOW` (`1`), `RED` (`2`), and error (`3`) exit codes, verbose mode (`-v`), JSON output (`--json`), and recursive directory / macOS `.app` bundle traversal (`-r`, `--include-hidden`).
- **General Forensic Checks:** Magic byte detection, extension spoofing and double-extension executable detection, Unicode Bidi override spoofing (`U+202E`, etc.), Shannon entropy, embedded executable/polyglot signature scanning, and macOS `xattr` (`com.apple.quarantine`, `kMDItemWhereFroms`) plus resource fork inspection.
- **Document & Markup Analyzers:**
  - **PDF:** Stream decoding (`FlateDecode`, `ASCIIHex`, `ASCII85`), `/ObjStm` object streams, hex-obfuscated names, active action/script detection (`/JS`, `/JavaScript`, `/Launch`, `/OpenAction`, `/AA`, `/AcroForm`, `/EmbeddedFile`, `/XFA`, `/JBIG2Decode`), `/URI` inspection, and trailing data after `%%EOF`.
  - **EPUB & Web/XML Markup:** XSS, `<script>`, inline `on*=` event handlers, XXE/external DTDs, XML entity bombs, CSS `url()`/`@import`, external resources, and embedded images (for EPUB and standalone `.html`, `.xhtml`, `.svg`, `.xml`, `.rels`).
- **Archive Analyzers:**
  - **ZIP / ZIP64 / OOXML:** Recursive inspection (up to depth 3) with decompression budgets and zip-bomb defenses, *Zip Slip*, dangerous symlinks, NUL-byte filenames, LFH/CD and CRC mismatches, trailing EOCD payloads, and OOXML VBA macro / external relationship checks.
  - **TAR & Compressed Streams:** `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`, `.tar.xz`, and standalone `.gz`/`.bz2`/`.xz` (*Tar Slip*, dangerous symlinks/hardlinks, device/FIFO entries, conflicting ustar/GNU/PAX headers, trailing payloads, and nested archives).
- **Image & Media Analyzers:** Structural validation, metadata script/executable scanning, and trailing EOF payload detection for PNG, JPEG, GIF, WebP, MP4/MOV/M4A, MP3 (ID3v2), MKV/WebM (EBML), FLAC, WAV/AVI (RIFF), and OGG.
- **Content Disarm & Reconstruction (CDR):** Non-destructive `--sanitize` workflow for EPUB, ZIP, PNG, JPEG, PDF (via Ghostscript / `qpdf` or `%%EOF` trimming), and standalone HTML/SVG/XML with automatic post-sanitization re-scan (`--out`, `--rm`).
- **Optional Online Reputation & Allowlist:** Opt-in SHA-256 hash lookups via VirusTotal v3 (`--vt`) and abuse.ch MalwareBazaar (`--mb`, `--online`) with automatic free-tier rate/quota tracking (`--quota`) and 7-day local cache, plus local SHA-256 allowlist management (`--allow`, `--unallow`, `--allowlist`).
- **Declarative Rules & Verification:** Embedded `config/rules.toml` schema (overridable via `WARDEN_RULES_PATH`) and automated test suite (`warden_tests`) with optional ASan/UBSan support (`-DWARDEN_ENABLE_SANITIZERS=ON`).

[Unreleased]: https://kim.taile1b534.ts.net/arvazvi/warden/compare/v1.0.0...HEAD
[1.0.0]: https://kim.taile1b534.ts.net/arvazvi/warden/releases/tag/v1.0.0
