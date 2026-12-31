# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.1] - 2026-12-31

### Changed
- **Large PDF Support (`src/util/bytes.hpp`, `src/analyzers/pdf.{hpp,cpp}`, `src/core/sanitize.cpp`, `src/core/cli.cpp`):**
  - Added read-only RAII `MappedFile` (`mmap` + `MADV_SEQUENTIAL`) and zero-copy `trim_ascii_sv` so PDFs larger than 512 MiB (including multi-GB files) are scanned and trimmed (`--sanitize` fallback) without loading the entire file into heap memory.
  - Eliminated unnecessary full-stream copies during PDF direct-object parsing and trailing `%%EOF` inspection, added a strict $O(N)$ `string_view::find` fast-path for `trailer` scanning, and added GB size formatting in CLI output.

### Fixed
- **Embedded Executable Signature False Positives (`src/core/common.cpp`):** Validated structural binary headers for ELF, Mach-O (64-bit LE/BE, 32-bit LE), Mach-O Fat, and Java `.class` inside `scan_embedded_exec_signatures()` so random 4-byte collisions in large high-entropy streams (e.g. multi-GB linearized PDFs) no longer trigger false `RED` verdicts while real embedded binaries remain detected.
- **Regression Tests:** Added tests covering >512 MiB sparse PDF scanning via `MappedFile` and embedded executable header validation (75/75 passing under Release and Debug ASan+UBSan).

## [1.1.0] - 2026-12-21

### Added
- **Bounded Bencode Parser (`src/util/bencode.{hpp,cpp}`):** Strict, zero-dependency BEP 3 parser with configurable nesting depth and node-count limits (fail-closed against parser DoS bombs), raw-slice tracking for deterministic `infohash` computation, and anomaly reporting for duplicate keys, unsorted keys, and non-canonical integers/lengths.
- **Static BitTorrent (`.torrent`) Analyzer (`src/analyzers/torrent.{hpp,cpp}`):**
  - Supports BitTorrent v1 (BEP 3), v2 (BEP 52 `file tree` & `piece layers`), and hybrid manifests, both standalone and nested inside ZIP/TAR/compressed archives.
  - Detects *Torrent Slip* path traversal across `info.name`, `info.files[].path`, `path.utf-8`, and v2 `file tree`; embedded NUL bytes; Unicode Bidi override spoofing; double-extension executable disguises (including `.lnk`, `.chm`, etc.); escaping BEP 47 symlinks; media-bait executable lures (`TORRENT_MEDIA_BAIT_EXEC`); internet shortcuts (`.url`, `.webloc`, `.inetloc`); duplicate `info`/dictionary keys; hybrid v1/v2 file-list divergence; piece length/count mismatches; trailing EOF payloads/polyglots; metadata XSS/script markers; and tracker/web-seed URL injection, dangerous schemes, or private/localhost IP SSRF targets.
  - Emits structured `metadata.torrent` (`version`, `name`, `infohash_v1`, `infohash_v2`, `private`, `piece_length`, `file_count`, `total_bytes`, `trackers`, `web_seed_count`, `created_by`, `creation_date`, `comment`) and a `TORRENT_SUMMARY` `INFO` finding in verbose/JSON output.
- **Declarative `[torrent]` Rules (`config/rules.toml`):** Configurable scan limits, top-level keys, allowed tracker/web-seed schemes, risky/shortcut extensions, metadata script markers, and media-bait release patterns, with backward compatibility for v1.0.0 custom rule files.
- **Regression Tests:** Added 6 new test suites covering Bencode parsing, SHA-1 vectors, clean v1/v2/hybrid manifests, path/symlink/Bidi/NUL/double-extension attacks, media-bait lures, SSRF/URL injection/XSS/polyglots, parser bombs, nested archive `.torrent` files, and v1.0.0 rules compatibility (73/73 passing under Release and Debug ASan+UBSan).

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

[Unreleased]: https://kim.taile1b534.ts.net/arvazvi/warden/compare/v1.1.1...HEAD
[1.1.1]: https://kim.taile1b534.ts.net/arvazvi/warden/compare/v1.1.0...v1.1.1
[1.1.0]: https://kim.taile1b534.ts.net/arvazvi/warden/compare/v1.0.0...v1.1.0
[1.0.0]: https://kim.taile1b534.ts.net/arvazvi/warden/releases/tag/v1.0.0
