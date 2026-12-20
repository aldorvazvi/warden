# warden

Escáner forense estático y determinista en C++20 para descargas (reescritura nativa de `fscan`).

## Formatos soportados
- **Documentos:** PDF (`FlateDecode`, `/ObjStm`, nombres ofuscados hex, `/JS`, `/Launch`, `/OpenAction`, `/AA`, `/EmbeddedFile`, `/XFA`, `/JBIG2Decode`, `%%EOF` y `/URI`), EPUB (XSS, `<script>`, `on*=`, XXE, recursos externos, imágenes internas).
- **Comprimidos:** ZIP (incluyendo **ZIP/EPUB anidados** hasta profundidad 3 con presupuesto anti *zip bomb*), TAR / `.tar.gz` / `.tgz` / `.tar.bz2` / `.tar.xz` (*Tar Slip*, symlinks peligrosos, ejecutables disfrazados y ZIPs anidados).
- **Multimedia e imágenes:** PNG, JPEG, MP4/MOV/M4A, MP3 (ID3v2), MKV/WebM (EBML), FLAC, WAV/AVI (RIFF) y OGG.
- **Detección general:** *Magic bytes*, spoofing de extensión, dobles extensiones (`.mp3.command`), caracteres Unicode RLO (`U+202E`), entropía de Shannon, `xattr` nativo de macOS (`quarantine`, `WhereFroms` vía CoreFoundation) y *resource forks*.
- **Reputación online opcional (solo consulta por SHA-256, nunca sube archivos):** VirusTotal v3 (`--vt`), MalwareBazaar (`--mb`) o ambos (`--online`), con **tracker automático de cuotas** (4/min, 500/día, 15,500/mes UTC) y **caché local de 7 días**.
- **Sanitización no destructiva (CDR):** `--sanitize` crea una copia limpia (`<nombre>.clean.<ext>`) de EPUB, ZIP, PNG/JPEG o PDF y la re-escanea automáticamente.
- **Allowlist local por SHA-256:** `--allow` / `--unallow` / `--allowlist` en `~/.config/warden/allowlist.json` (solo baja `YELLOW` → `GREEN`, nunca silencia `RED`).

## Compilación y pruebas

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Configuración y reglas

- Reglas declarativas en [`config/rules.toml`](config/rules.toml) (también embebidas en el binario como respaldo; sobrescribibles con `WARDEN_RULES_PATH`).
- Configuración local en `~/.config/warden/` (sobrescribible con `WARDEN_CONFIG_DIR`).

## Uso

```bash
# Escaneo local 100 % offline y determinista
./build/warden ~/Downloads

# Escaneo + consulta a VirusTotal por SHA-256
./build/warden --set-vt-key
./build/warden --vt ~/Downloads
./build/warden --quota

# Sanitizar un EPUB / PNG / JPEG / ZIP / PDF
./build/warden --sanitize "libro.epub"
./build/warden --sanitize "libro.epub" --out "libro_limpio.epub"
./build/warden --sanitize "libro.epub" --rm

# Allowlist local por SHA-256
./build/warden --allow "archivo.pdf" --reason "Auditado manualmente"
./build/warden --allowlist
./build/warden --unallow "archivo.pdf"

# Modo detallado / JSON / recursivo
./build/warden -v archivo.pdf
./build/warden --json ~/Downloads
./build/warden -r --include-hidden ~/Downloads
```

## Semáforo y códigos de salida (*exit codes*)

| Veredicto | Exit code | Significado |
|---|---|---|
| `GREEN` | `0` | Sin hallazgos de riesgo (o aprobado vía allowlist tras revisión) |
| `YELLOW` | `1` | Advertencias (corrupción estructural, enlaces `javascript:` en URI, URLs externas en EPUB, ejecutables, datos sobrantes, cuota agotada, etc.) |
| `RED` | `2` | Peligro (scripts activos, `/Launch`, XXE, Zip/Tar Slip, spoofing de extensión, binarios embebidos, RLO Unicode, detección en VT/MalwareBazaar) |
| Error | `3` | Error de argumentos o archivo ilegible |
