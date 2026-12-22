# warden

Deterministic, offline-first static forensic scanner and CDR sanitizer written in C++20 for inspecting downloads.

## Features & Supported Formats

- **Documents & Markup:**
  - **PDF:** `FlateDecode` / `ASCIIHex` / `ASCII85` streams, `/ObjStm` object streams, hex-obfuscated names, `/JS` / `/JavaScript`, `/Launch`, `/OpenAction`, `/AA`, `/AcroForm`, `/EmbeddedFile`, `/XFA`, `/JBIG2Decode`, trailing data after `%%EOF`, and `/URI` inspection.
  - **EPUB & Web/XML Markup:** XSS, `<script>`, inline `on*=` event handlers, XXE / external DTDs, XML entity bombs, CSS `url()` / `@import`, external resources, and embedded images (for EPUB as well as standalone `.html`, `.xhtml`, `.svg`, `.xml`, `.rels`).
- **Archives:**
  - **ZIP / ZIP64 / OOXML:** Recursive inspection of nested ZIP/EPUB/PDF/TAR archives (up to depth 3) with decompression budgets and zip-bomb defenses, *Zip Slip* path traversal, dangerous symlinks, NUL-byte filenames, LFH/CD mismatches, CRC mismatches, trailing EOCD payloads, and OOXML VBA macros / external relationships.
  - **TAR & Compressed Streams:** `.tar`, `.tar.gz` / `.tgz`, `.tar.bz2`, `.tar.xz`, and standalone `.gz` / `.bz2` / `.xz` (*Tar Slip*, dangerous symlinks/hardlinks, special device/FIFO entries, conflicting ustar/GNU/PAX names, disguised executables, trailing payloads, and nested archives).
- **BitTorrent Metainfo (`.torrent`):**
  - Bounded, strict Bencode parser (BEP 3 / BEP 47 / BEP 52) supporting BitTorrent v1, v2, and hybrid manifests (both standalone and nested inside ZIP/TAR archives).
  - Computes `infohash` v1 (SHA-1) and v2 (SHA-256), detects *Torrent Slip* path traversal (`..`, absolute paths, Windows drives, `path.utf-8` differentials), NUL-byte paths, Unicode Bidi spoofing, double-extension executable disguises (e.g. `.mkv.lnk`), escaping BEP 47 symlinks, media-bait executable lures, `.url`/`.webloc` shortcuts, duplicate/non-canonical Bencode keys, hybrid v1/v2 file-list divergence, tracker/web-seed SSRF & CRLF injection, metadata XSS/script markers, Bencode nesting/node bombs, and trailing payloads.
- **Images & Media:** PNG, JPEG, GIF, WebP, MP4/MOV/M4A, MP3 (ID3v2), MKV/WebM (EBML), FLAC, WAV/AVI (RIFF), and OGG (structure validation, metadata script/executable scanning, and trailing EOF payload detection).
- **General Detection:** Magic bytes, extension spoofing, double extensions (e.g. `.mp3.command`), Unicode Bidi override characters (`U+202E`, etc.), Shannon entropy, embedded executable/polyglot signatures, and native macOS `xattr` metadata (`com.apple.quarantine`, `kMDItemWhereFroms` via CoreFoundation) plus resource forks.
- **Optional Online Reputation (SHA-256 lookup only — never uploads files):** VirusTotal v3 (`--vt`), abuse.ch MalwareBazaar (`--mb`), or both (`--online`), with an **automatic free-tier quota tracker** (4/min, 500/day, 15,500/month UTC) and a **7-day local cache**.
- **Non-Destructive Sanitization (CDR):** `--sanitize` creates a clean copy (`<stem>.clean<ext>`) of EPUB, ZIP, PNG, JPEG, PDF (via Ghostscript / `qpdf` or `%%EOF` trimming), or standalone HTML/SVG/XML markup and automatically re-scans it.
- **Local SHA-256 Allowlist:** `--allow` / `--unallow` / `--allowlist` stored in `~/.config/warden/allowlist.json` (only downgrades `YELLOW` → `GREEN`; never suppresses `RED`).

## Build & Test

### Requirements
- CMake ≥ 3.20 and a C++20 compiler
- `zlib`, `bzip2`, `libcurl`, `libpcre2-8` (via `pkg-config`), and optionally `liblzma` (for `.xz` support)
- Optional for full PDF CDR reconstruction: Ghostscript (`gs`) or `qpdf`

### Compile & Run Tests

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

To build with AddressSanitizer and UndefinedBehaviorSanitizer:

```bash
cmake -B build-asan -DCMAKE_BUILD_TYPE=Debug -DWARDEN_ENABLE_SANITIZERS=ON
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure
```

## Configuration & Rules

- Declarative rules live in [`config/rules.toml`](config/rules.toml) and are embedded into the binary at build time (overridable via `WARDEN_RULES_PATH`).
- Local configuration, cache, quota state, and allowlist are stored in `~/.config/warden/` with `0600` permissions (overridable via `WARDEN_CONFIG_DIR`).

## Usage

```bash
# 100% offline, deterministic local scan
./build/warden ~/Downloads

# Scan + VirusTotal SHA-256 hash lookup
./build/warden --set-vt-key
./build/warden --vt ~/Downloads
./build/warden --quota

# Sanitize (CDR) an EPUB / PNG / JPEG / ZIP / PDF / SVG / HTML
./build/warden --sanitize "book.epub"
./build/warden --sanitize "book.epub" --out "book_clean.epub"
./build/warden --sanitize "book.epub" --rm

# Local SHA-256 allowlist
./build/warden --allow "document.pdf" --reason "Manually audited"
./build/warden --allowlist
./build/warden --unallow "document.pdf"

# Verbose / JSON / recursive modes
./build/warden -v document.pdf
./build/warden --json ~/Downloads
./build/warden -r --include-hidden ~/Downloads
```

## Verdicts & Exit Codes

| Verdict | Exit code | Meaning |
|---|---|---|
| `GREEN` | `0` | No risk findings (or approved via allowlist after review) |
| `YELLOW` | `1` | Warnings (structural corruption, suspicious URIs, external URLs in EPUB, standalone executables, trailing data, exhausted API quota, etc.) |
| `RED` | `2` | Danger (active scripts, `/Launch`, XXE, Zip/Tar Slip, extension spoofing, embedded binaries, Unicode Bidi spoofing, VirusTotal/MalwareBazaar detection) |
| Error | `3` | Invalid arguments or unreadable file |
