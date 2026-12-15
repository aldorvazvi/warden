package rules

import (
	"fmt"
	"os"

	"github.com/BurntSushi/toml"
)

// Rules represents the top-level structure of config/rules.toml.
type Rules struct {
	SchemaVersion int         `toml:"schema_version"`
	Common        CommonRules `toml:"common"`
	PDF           PDFRules    `toml:"pdf"`
	EPUB          EPUBRules   `toml:"epub"`
	Media         MediaRules  `toml:"media"`
	Limits        Limits      `toml:"limits"`
}

// CommonRules holds shared file type, extension, signature, and metadata rules.
type CommonRules struct {
	BidiChars                  []string                `toml:"bidi_chars"`
	ExecutableExtensions       []string                `toml:"executable_extensions"`
	NonExecDocumentOrMediaExts []string                `toml:"non_exec_document_or_media_exts"`
	ExecutableTypes            []string                `toml:"executable_types"`
	MediaTypes                 []string                `toml:"media_types"`
	TarCandidateTypes          []string                `toml:"tar_candidate_types"`
	ExpectedTypes              map[string][]string     `toml:"expected_types"`
	PolyglotExecSignatures     []PolyglotExecSignature `toml:"polyglot_exec_signatures"`
	MagicSignatures            []MagicSignature        `toml:"magic_signatures"`
	XMLHTMLPrefixes            []string                `toml:"xml_html_prefixes"`
	MacOSXAttrs                MacOSXAttrs             `toml:"macos_xattrs"`
}

// PolyglotExecSignature defines an embedded executable or script signature.
type PolyglotExecSignature struct {
	Hex   string `toml:"hex,omitempty"`
	ASCII string `toml:"ascii,omitempty"`
	Label string `toml:"label"`
}

// MagicSignature defines a byte-level signature for identifying a file type.
type MagicSignature struct {
	Type            string `toml:"type"`
	Offset          int    `toml:"offset"`
	ASCII           string `toml:"ascii,omitempty"`
	Hex             string `toml:"hex,omitempty"`
	MaskHex         string `toml:"mask_hex,omitempty"`
	MinLength       int    `toml:"min_length,omitempty"`
	ContainsASCII   string `toml:"contains_ascii,omitempty"`
	ContainsWindow  int    `toml:"contains_window,omitempty"`
	SecondaryOffset int    `toml:"secondary_offset,omitempty"`
	SecondaryASCII  string `toml:"secondary_ascii,omitempty"`
}

// MacOSXAttrs holds macOS extended attribute names.
type MacOSXAttrs struct {
	Quarantine string `toml:"quarantine"`
	WhereFrom  string `toml:"where_from"`
}

// PDFRules holds detection rules for PDF files.
type PDFRules struct {
	DangerousNames              []string      `toml:"dangerous_names"`
	HexObfuscatedDangerousNames []string      `toml:"hex_obfuscated_dangerous_names"`
	OpenActionDangerousTokens   []string      `toml:"openaction_dangerous_tokens"`
	JSFlagContextTokens         []string      `toml:"js_flag_context_tokens"`
	StreamMaliciousPatterns     []PatternRule `toml:"stream_malicious_patterns"`
	URISchemes                  PDFURISchemes `toml:"uri_schemes"`
}

// PatternRule defines a regex pattern with a description.
type PatternRule struct {
	Pattern         string `toml:"pattern"`
	Description     string `toml:"description"`
	CaseInsensitive bool   `toml:"case_insensitive"`
}

// PDFURISchemes categorizes URI schemes found in PDFs.
type PDFURISchemes struct {
	SuspiciousActive []string `toml:"suspicious_active"`
	LocalFile        []string `toml:"local_file"`
	ExternalWeb      []string `toml:"external_web"`
}

// EPUBRules holds detection and sanitization rules for EPUB files.
type EPUBRules struct {
	MarkupExtensions      []string          `toml:"markup_extensions"`
	StdXMLNamespaces      []string          `toml:"std_xml_namespaces"`
	EventHandlerNames     []string          `toml:"event_handler_names"`
	DangerousHTMLPatterns []HTMLPatternRule `toml:"dangerous_html_patterns"`
	WarnHTMLPatterns      []HTMLPatternRule `toml:"warn_html_patterns"`
	Sanitize              EPUBSanitizeRules `toml:"sanitize"`
}

// HTMLPatternRule defines a coded regex pattern for EPUB HTML/XML inspection.
type HTMLPatternRule struct {
	Pattern         string `toml:"pattern"`
	Code            string `toml:"code"`
	Description     string `toml:"description"`
	CaseInsensitive bool   `toml:"case_insensitive"`
}

// EPUBSanitizeRules defines HTML tags stripped during EPUB sanitization.
type EPUBSanitizeRules struct {
	StripPairedTags []string `toml:"strip_paired_tags"`
	StripVoidTags   []string `toml:"strip_void_tags"`
}

// MediaRules holds inspection rules for media and image files.
type MediaRules struct {
	MetadataScriptMarkers   []string                  `toml:"metadata_script_markers"`
	RIFFInspectedChunks     []string                  `toml:"riff_inspected_chunks"`
	MKVTopLevelElementIDs   []uint32                  `toml:"mkv_top_level_element_ids"`
	FLACInspectedBlockTypes []int                     `toml:"flac_inspected_block_types"`
	FLACTextBlockTypes      []int                     `toml:"flac_text_block_types"`
	ImageEOFMarkers         map[string]ImageEOFMarker `toml:"image_eof_markers"`
}

// ImageEOFMarker defines an end-of-file marker and trailing byte offset for an image format.
type ImageEOFMarker struct {
	ASCII      string `toml:"ascii,omitempty"`
	Hex        string `toml:"hex,omitempty"`
	TailOffset int    `toml:"tail_offset"`
}

// Limits defines archive size, recursion depth, and decompression bomb thresholds.
type Limits struct {
	ZipMaxEntrySizeBytes         int64   `toml:"zip_max_entry_size_bytes"`
	ZipMaxTotalUncompBudgetBytes int64   `toml:"zip_max_total_uncomp_budget_bytes"`
	ZipMaxDepth                  int     `toml:"zip_max_depth"`
	ZipBombMinUncompBytes        int64   `toml:"zip_bomb_min_uncomp_bytes"`
	ZipBombMinRatio              float64 `toml:"zip_bomb_min_ratio"`
	TarMaxEntrySizeBytes         int64   `toml:"tar_max_entry_size_bytes"`
	TarMaxTotalBudgetBytes       int64   `toml:"tar_max_total_budget_bytes"`
	TarBombMinUncompBytes        int64   `toml:"tar_bomb_min_uncomp_bytes"`
	TarBombMinRatio              float64 `toml:"tar_bomb_min_ratio"`
}

// Parse decodes TOML rules data into a Rules struct, rejecting unknown fields.
func Parse(data []byte) (*Rules, error) {
	var r Rules
	md, err := toml.Decode(string(data), &r)
	if err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf("parse rules: unknown fields: %v", undecoded)
	}
	return &r, nil
}

// Load reads and parses a rules TOML file from disk.
func Load(path string) (*Rules, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules file: %w", err)
	}
	return Parse(data)
}
