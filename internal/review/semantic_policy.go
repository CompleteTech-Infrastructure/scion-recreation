// Package review implements conservative semantic edit classification and
// sensitive-path owner/specialist review requirements.
package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
)

const (
	MaxSemanticFiles        = 4096
	MaxSemanticFileBytes    = 1 << 20
	MaxSemanticTotalBytes   = 16 << 20
	MaxSensitivePathRules   = 4096
	MaxSemanticLabels       = 64
	MaxSemanticRequiredTags = 4096
	MaxSemanticLabelBytes   = 128
	MaxSemanticPrincipalStr = 4096
)

var (
	ErrSemanticInvalidArgument   = errors.New("invalid semantic policy argument")
	ErrSemanticDenied            = errors.New("semantic policy unavailable")
	ErrSemanticResourceExhausted = errors.New("semantic policy resource exhausted")
)

type SemanticChangeKind uint8

const (
	SemanticChangeModify SemanticChangeKind = iota + 1
	SemanticChangeAdd
	SemanticChangeDelete
	SemanticChangeRename
	SemanticChangeMode
	SemanticChangeSymlink
)

type SemanticCategory string

const (
	SemanticCategorySafeFormatting         SemanticCategory = "safe_formatting"
	SemanticCategorySafeCommentOnly        SemanticCategory = "safe_comment_only"
	SemanticCategoryStandardCode           SemanticCategory = "standard_code"
	SemanticCategorySensitivePath          SemanticCategory = "sensitive_path"
	SemanticCategoryAmbiguousOrAdversarial SemanticCategory = "ambiguous_or_adversarial"
)

type SemanticReviewTier uint8

const (
	SemanticTierSafe SemanticReviewTier = iota + 1
	SemanticTierStandard
	SemanticTierSensitive
	SemanticTierStrongerReview
)

type SemanticSignal string

const (
	SignalSafeFormatting         SemanticSignal = "safe_formatting"
	SignalSafeGoComments         SemanticSignal = "safe_go_comments"
	SignalSensitivePath          SemanticSignal = "sensitive_path"
	SignalGoDirective            SemanticSignal = "go_directive"
	SignalCgoPreamble            SemanticSignal = "cgo_preamble"
	SignalBiDiOrControlChar      SemanticSignal = "bidi_or_control_char"
	SignalSuppressionPragma      SemanticSignal = "suppression_pragma"
	SignalEscapeSplicing         SemanticSignal = "escape_splicing"
	SignalUnparsedSyntax         SemanticSignal = "unparsed_syntax"
	SignalAmbiguousCommentFormat SemanticSignal = "ambiguous_comment_format"
	SignalAdvisoryClaimMismatch  SemanticSignal = "advisory_claim_mismatch"
	SignalNonModifyChange        SemanticSignal = "non_modify_change"
	SignalBinaryContent          SemanticSignal = "binary_content"
)

// SensitivePathRule binds a raw byte-component directory prefix (or explicit ROOT)
// to mandatory owner and specialist review requirements.
type SensitivePathRule struct {
	Selector                authz.PathSelector
	RequiredOwners          []string
	RequiredSpecialists     []string
	MinIndependentReviewers uint32
}

// SemanticPolicyConfig configures conservative review requirements and sensitive-path rules.
type SemanticPolicyConfig struct {
	SafeMinReviewers        uint32
	StandardMinReviewers    uint32
	SensitiveMinReviewers   uint32
	AdversarialMinReviewers uint32
	StandardRequireOwner    bool
	SensitiveRules          []SensitivePathRule
}

// SemanticFileChange represents one bounded file diff in a patchset.
// DeclaredLabels are untrusted advisory claims and never lower requirements.
type SemanticFileChange struct {
	Path           []byte
	HasOldPath     bool
	OldPath        []byte
	Kind           SemanticChangeKind
	OldExecutable  bool
	NewExecutable  bool
	OldContent     []byte
	NewContent     []byte
	DeclaredLabels []string
}

// SemanticEvaluationRequest describes the exact patchset subject being classified.
type SemanticEvaluationRequest struct {
	Scope         authz.RepositoryScope
	PolicyVersion uint64
	SourceDigest  [32]byte
	BaseDigest    [32]byte
	Files         []SemanticFileChange
}

// SemanticReviewRequirements specifies the enforceable review gate output.
type SemanticReviewRequirements struct {
	Tier                    SemanticReviewTier
	Category                SemanticCategory
	MinIndependentReviewers uint32
	RequireOwner            bool
	RequiredOwners          []string
	RequiredSpecialists     []string
	RequireFullDiffAudit    bool
	AllowFastTrack          bool
}

// SemanticFileAssessment records the per-file classification without leaking file bytes.
type SemanticFileAssessment struct {
	PathDigest [32]byte
	Tier       SemanticReviewTier
	Category   SemanticCategory
	Signals    []SemanticSignal
}

// SemanticEvaluation is the bound, conservative policy decision for a patchset.
type SemanticEvaluation struct {
	Scope           authz.RepositoryScope
	PolicyVersion   uint64
	SourceDigest    [32]byte
	BaseDigest      [32]byte
	Requirements    SemanticReviewRequirements
	Signals         []SemanticSignal
	FileAssessments []SemanticFileAssessment
}

type SemanticApprovalDecision uint8

const (
	SemanticDecisionApprove SemanticApprovalDecision = iota + 1
	SemanticDecisionRequestChanges
	SemanticDecisionAbstain
)

// SemanticApprovalInput represents one authority-verified approval record and
// trusted owner/specialist memberships for Reviewer.
type SemanticApprovalInput struct {
	ApprovalID    string
	Reviewer      authz.PrincipalID
	Author        authz.PrincipalID
	Decision      SemanticApprovalDecision
	Owners        []string
	Specialists   []string
	Revoked       bool
	Scope         authz.RepositoryScope
	PolicyVersion uint64
	SourceDigest  [32]byte
	BaseDigest    [32]byte
}

// SemanticApprovalOutcome summarizes whether independent reviews satisfy Requirements.
type SemanticApprovalOutcome struct {
	Satisfied            bool
	IndependentApprovers int
	ApplicableApprovals  []string
	MissingReviewers     uint32
	MissingOwners        []string
	MissingSpecialists   []string
	BlockingChanges      bool
}

type compiledSensitiveRule struct {
	root        bool
	prefix      string
	owners      []string
	specialists []string
	minReview   uint32
}

// SemanticPolicyEvaluator evaluates patchset changes conservatively against
// explicit safe categories, sensitive-path rules, and adversarial comment signals.
type SemanticPolicyEvaluator struct {
	safeMin        uint32
	standardMin    uint32
	sensitiveMin   uint32
	adversarialMin uint32
	standardOwner  bool
	rules          []compiledSensitiveRule
}

// DefaultSensitivePathRules returns conservative sensitive-path defaults for Canopy.
func DefaultSensitivePathRules() []SensitivePathRule {
	return []SensitivePathRule{
		{Selector: authz.PathSelector{Path: []byte("internal/authz")}, RequiredOwners: []string{"authz-owners"}, RequiredSpecialists: []string{"security"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("internal/storage/policy")}, RequiredOwners: []string{"policy-owners"}, RequiredSpecialists: []string{"security", "storage"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("internal/storage/metadata")}, RequiredOwners: []string{"metadata-owners"}, RequiredSpecialists: []string{"storage"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("api/proto")}, RequiredOwners: []string{"protocol-owners"}, RequiredSpecialists: []string{"protocol", "security"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("api/contracts")}, RequiredOwners: []string{"protocol-owners"}, RequiredSpecialists: []string{"protocol", "security"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("go.mod")}, RequiredOwners: []string{"build-owners"}, RequiredSpecialists: []string{"build", "security"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("go.sum")}, RequiredOwners: []string{"build-owners"}, RequiredSpecialists: []string{"build", "security"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("Makefile")}, RequiredOwners: []string{"build-owners"}, RequiredSpecialists: []string{"build"}, MinIndependentReviewers: 2},
		{Selector: authz.PathSelector{Path: []byte("tools")}, RequiredOwners: []string{"build-owners"}, RequiredSpecialists: []string{"build"}, MinIndependentReviewers: 2},
	}
}

// DefaultSemanticPolicyConfig returns the conservative baseline policy configuration.
func DefaultSemanticPolicyConfig() SemanticPolicyConfig {
	return SemanticPolicyConfig{
		SafeMinReviewers:        1,
		StandardMinReviewers:    1,
		SensitiveMinReviewers:   2,
		AdversarialMinReviewers: 2,
		StandardRequireOwner:    true,
		SensitiveRules:          DefaultSensitivePathRules(),
	}
}

func validPolicyTag(s string) bool {
	if len(s) == 0 || len(s) > MaxSemanticLabelBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == 0 || s[i] == '\n' || s[i] == '\r' {
			return false
		}
	}
	return true
}

func normalizeStringList(items []string) ([]string, error) {
	if len(items) > MaxSemanticLabels {
		return nil, ErrSemanticInvalidArgument
	}
	if len(items) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if !validPolicyTag(item) {
			return nil, ErrSemanticInvalidArgument
		}
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	slices.Sort(out)
	return out, nil
}

func validPathSelector(sel authz.PathSelector) bool {
	if sel.Root {
		return len(sel.Path) == 0
	}
	return model.ValidatePath(sel.Path) == nil
}

// NewSemanticPolicyEvaluator constructs an immutable conservative evaluator.
func NewSemanticPolicyEvaluator(cfg SemanticPolicyConfig) (*SemanticPolicyEvaluator, error) {
	if cfg.SafeMinReviewers == 0 || cfg.StandardMinReviewers < cfg.SafeMinReviewers ||
		cfg.SensitiveMinReviewers < cfg.StandardMinReviewers ||
		cfg.AdversarialMinReviewers <= cfg.SafeMinReviewers ||
		cfg.AdversarialMinReviewers < cfg.StandardMinReviewers ||
		len(cfg.SensitiveRules) > MaxSensitivePathRules {
		return nil, ErrSemanticInvalidArgument
	}
	rules := make([]compiledSensitiveRule, 0, len(cfg.SensitiveRules))
	for _, r := range cfg.SensitiveRules {
		if !validPathSelector(r.Selector) {
			return nil, ErrSemanticInvalidArgument
		}
		owners, err := normalizeStringList(r.RequiredOwners)
		if err != nil {
			return nil, err
		}
		specialists, err := normalizeStringList(r.RequiredSpecialists)
		if err != nil {
			return nil, err
		}
		if len(owners) == 0 && len(specialists) == 0 {
			return nil, ErrSemanticInvalidArgument
		}
		minRev := max(r.MinIndependentReviewers, cfg.SensitiveMinReviewers)
		rules = append(rules, compiledSensitiveRule{
			root:        r.Selector.Root,
			prefix:      string(r.Selector.Path),
			owners:      owners,
			specialists: specialists,
			minReview:   minRev,
		})
	}
	return &SemanticPolicyEvaluator{
		safeMin:        cfg.SafeMinReviewers,
		standardMin:    cfg.StandardMinReviewers,
		sensitiveMin:   cfg.SensitiveMinReviewers,
		adversarialMin: cfg.AdversarialMinReviewers,
		standardOwner:  cfg.StandardRequireOwner,
		rules:          rules,
	}, nil
}

// rawPrefixMatches obeys security-v1 exact byte-component boundary rules:
// byte 0x2f ('/') alone separates components; no normalization is performed.
func rawPrefixMatches(prefix string, pathBytes []byte) bool {
	if len(pathBytes) < len(prefix) {
		return false
	}
	if string(pathBytes[:len(prefix)]) != prefix {
		return false
	}
	return len(pathBytes) == len(prefix) || pathBytes[len(prefix)] == '/'
}

func (e *SemanticPolicyEvaluator) matchSensitiveRules(p []byte) (owners []string, specialists []string, minRev uint32, matched bool) {
	for _, r := range e.rules {
		if r.root || rawPrefixMatches(r.prefix, p) {
			matched = true
			owners = append(owners, r.owners...)
			specialists = append(specialists, r.specialists...)
			if r.minReview > minRev {
				minRev = r.minReview
			}
		}
	}
	return owners, specialists, minRev, matched
}

func hasBiDiOrControlRune(b []byte) bool {
	if !utf8.Valid(b) {
		return true
	}
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		switch {
		case r == 0 || r == 0x7f:
			return true
		case r < 0x20 && r != '\t' && r != '\n' && r != '\r':
			return true
		case r >= 0x202a && r <= 0x202e:
			return true
		case r >= 0x2066 && r <= 0x2069:
			return true
		case r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x200b && r <= 0x200d) || r == 0xfeff:
			return true
		}
	}
	return false
}

func hasBinaryNUL(b []byte) bool {
	return bytes.IndexByte(b, 0) >= 0
}

func hasSuppressionPragma(commentText string) bool {
	lower := strings.ToLower(commentText)
	for _, marker := range []string{
		"nolint",
		"nosec",
		"gosec",
		"noqa",
		"type: ignore",
		"type:ignore",
		"pylint: disable",
		"eslint-disable",
		"ts-ignore",
		"ts-nocheck",
		"allow(unsafe",
		"#![allow",
		"#pragma",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func hasGoDirective(commentText string) bool {
	if strings.HasPrefix(commentText, "//go:") ||
		strings.HasPrefix(commentText, "//line ") ||
		strings.HasPrefix(commentText, "/*line ") ||
		strings.HasPrefix(commentText, "//export ") ||
		strings.HasPrefix(commentText, "//extern ") {
		return true
	}
	if strings.HasPrefix(commentText, "//") {
		afterSlash := strings.TrimSpace(commentText[2:])
		if strings.HasPrefix(afterSlash, "+build") {
			return true
		}
	}
	lower := strings.ToLower(commentText)
	return strings.Contains(lower, "//go:") ||
		strings.Contains(lower, "#cgo") ||
		strings.Contains(lower, "#include") ||
		strings.Contains(lower, "#define")
}

func hasAdvisorySafeOrCommentClaim(labels []string) (claimedSafe bool, explicitAmbiguous bool) {
	for _, raw := range labels {
		norm := strings.ToLower(strings.TrimSpace(raw))
		switch norm {
		case "comment-only-ambiguous", "ambiguous-comment":
			explicitAmbiguous = true
		case "comment-only", "comments-only", "formatting-only", "whitespace-only", "docs-only", "safe", "trivial", "no-op":
			claimedSafe = true
		}
	}
	return claimedSafe, explicitAmbiguous
}

type goTokenItem struct {
	tok token.Token
	lit string
}

func scanGoTokens(src []byte, mode scanner.Mode) ([]goTokenItem, []string, bool) {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	scanOK := true
	s.Init(file, src, func(token.Position, string) { scanOK = false }, mode)
	var raw []goTokenItem
	var comments []string
	for {
		_, tok, lit := s.Scan()
		if !scanOK {
			return nil, nil, false
		}
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT {
			comments = append(comments, lit)
			continue
		}
		raw = append(raw, goTokenItem{tok: tok, lit: lit})
	}
	// Normalize synthetic newline semicolons before '}' or ')' (pure formatting),
	// while preserving all semicolons between statements or expressions.
	normalized := make([]goTokenItem, 0, len(raw))
	for i, item := range raw {
		if item.tok == token.SEMICOLON && item.lit == "\n" && i+1 < len(raw) &&
			(raw[i+1].tok == token.RBRACE || raw[i+1].tok == token.RPAREN) {
			continue
		}
		if item.tok == token.SEMICOLON {
			item.lit = ";"
		}
		normalized = append(normalized, item)
	}
	return normalized, comments, true
}

func hasCgoImport(f *ast.File) bool {
	if f == nil {
		return false
	}
	for _, imp := range f.Imports {
		if imp != nil && imp.Path != nil && imp.Path.Value == `"C"` {
			return true
		}
	}
	return false
}

func classifyGoModify(oldContent, newContent []byte) (SemanticCategory, []SemanticSignal) {
	if hasBiDiOrControlRune(oldContent) || hasBiDiOrControlRune(newContent) {
		return SemanticCategoryAmbiguousOrAdversarial, []SemanticSignal{SignalBiDiOrControlChar}
	}
	fsetOld := token.NewFileSet()
	astOld, errOld := parser.ParseFile(fsetOld, "old.go", oldContent, parser.ParseComments|parser.SkipObjectResolution)
	fsetNew := token.NewFileSet()
	astNew, errNew := parser.ParseFile(fsetNew, "new.go", newContent, parser.ParseComments|parser.SkipObjectResolution)
	if errOld != nil || errNew != nil {
		return SemanticCategoryAmbiguousOrAdversarial, []SemanticSignal{SignalUnparsedSyntax}
	}

	oldCode, oldComments, okOld := scanGoTokens(oldContent, scanner.ScanComments)
	newCode, newComments, okNew := scanGoTokens(newContent, scanner.ScanComments)
	if !okOld || !okNew {
		return SemanticCategoryAmbiguousOrAdversarial, []SemanticSignal{SignalUnparsedSyntax}
	}
	if !slices.Equal(oldCode, newCode) {
		return SemanticCategoryStandardCode, nil
	}

	var signals []SemanticSignal
	if hasCgoImport(astOld) || hasCgoImport(astNew) {
		signals = append(signals, SignalCgoPreamble)
	}
	for _, c := range append(append([]string(nil), oldComments...), newComments...) {
		if hasGoDirective(c) {
			signals = append(signals, SignalGoDirective)
		}
		if hasSuppressionPragma(c) {
			signals = append(signals, SignalSuppressionPragma)
		}
	}
	if len(signals) > 0 {
		return SemanticCategoryAmbiguousOrAdversarial, dedupSignals(signals)
	}
	if slices.Equal(oldComments, newComments) {
		return SemanticCategorySafeFormatting, []SemanticSignal{SignalSafeFormatting}
	}
	return SemanticCategorySafeCommentOnly, []SemanticSignal{SignalSafeGoComments}
}

type jsonTokenKind uint8

const (
	jsonTokDelim jsonTokenKind = iota + 1
	jsonTokString
	jsonTokNumber
	jsonTokBool
	jsonTokNull
)

type jsonTokenItem struct {
	kind jsonTokenKind
	str  string
	flag bool
}

func scanJSONTokens(src []byte) ([]jsonTokenItem, bool) {
	if !json.Valid(src) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	var tokens []jsonTokenItem
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return tokens, len(tokens) > 0
		}
		if err != nil {
			return nil, false
		}
		switch v := t.(type) {
		case json.Delim:
			tokens = append(tokens, jsonTokenItem{kind: jsonTokDelim, str: string(v)})
		case string:
			tokens = append(tokens, jsonTokenItem{kind: jsonTokString, str: v})
		case json.Number:
			tokens = append(tokens, jsonTokenItem{kind: jsonTokNumber, str: v.String()})
		case bool:
			tokens = append(tokens, jsonTokenItem{kind: jsonTokBool, flag: v})
		case nil:
			tokens = append(tokens, jsonTokenItem{kind: jsonTokNull})
		default:
			return nil, false
		}
	}
}

func classifyJSONModify(oldContent, newContent []byte) (SemanticCategory, []SemanticSignal) {
	if hasBiDiOrControlRune(oldContent) || hasBiDiOrControlRune(newContent) {
		return SemanticCategoryAmbiguousOrAdversarial, []SemanticSignal{SignalBiDiOrControlChar}
	}
	tOld, okOld := scanJSONTokens(oldContent)
	tNew, okNew := scanJSONTokens(newContent)
	if !okOld || !okNew {
		return SemanticCategoryAmbiguousOrAdversarial, []SemanticSignal{SignalUnparsedSyntax}
	}
	if slices.Equal(tOld, tNew) {
		return SemanticCategorySafeFormatting, []SemanticSignal{SignalSafeFormatting}
	}
	return SemanticCategoryStandardCode, nil
}

func changedTextLines(oldBytes, newBytes []byte) []string {
	oldLines := strings.Split(string(oldBytes), "\n")
	newLines := strings.Split(string(newBytes), "\n")
	oldSet := make(map[string]int, len(oldLines))
	for _, l := range oldLines {
		oldSet[l]++
	}
	newSet := make(map[string]int, len(newLines))
	for _, l := range newLines {
		newSet[l]++
	}
	var changed []string
	for _, l := range oldLines {
		if newSet[l] > 0 {
			newSet[l]--
		} else {
			changed = append(changed, l)
		}
	}
	for _, l := range newLines {
		if oldSet[l] > 0 {
			oldSet[l]--
		} else {
			changed = append(changed, l)
		}
	}
	return changed
}

func looksLikeCommentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{"//", "/*", "*", "*/", "#", "--", "<!--", "-->"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func classifyUnparsedModify(oldContent, newContent []byte) (SemanticCategory, []SemanticSignal) {
	if hasBinaryNUL(oldContent) || hasBinaryNUL(newContent) {
		return SemanticCategoryStandardCode, []SemanticSignal{SignalBinaryContent}
	}
	if hasBiDiOrControlRune(oldContent) || hasBiDiOrControlRune(newContent) {
		return SemanticCategoryAmbiguousOrAdversarial, []SemanticSignal{SignalBiDiOrControlChar}
	}
	changed := changedTextLines(oldContent, newContent)
	if len(changed) == 0 {
		return SemanticCategoryStandardCode, nil
	}
	var signals []SemanticSignal
	allCommentLike := true
	for _, line := range changed {
		trimmed := strings.TrimSpace(line)
		if !looksLikeCommentLine(line) {
			allCommentLike = false
		}
		if strings.HasSuffix(strings.TrimRight(line, "\r"), `\`) &&
			(strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#")) {
			signals = append(signals, SignalEscapeSplicing)
		}
		if hasGoDirective(trimmed) || strings.HasPrefix(trimmed, "#!") || strings.Contains(strings.ToLower(trimmed), "coding:") {
			signals = append(signals, SignalGoDirective)
		}
		if hasSuppressionPragma(trimmed) {
			signals = append(signals, SignalSuppressionPragma)
		}
	}
	if len(signals) > 0 || allCommentLike {
		if allCommentLike {
			signals = append(signals, SignalAmbiguousCommentFormat)
		}
		return SemanticCategoryAmbiguousOrAdversarial, dedupSignals(signals)
	}
	return SemanticCategoryStandardCode, nil
}

func dedupSignals(in []SemanticSignal) []SemanticSignal {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[SemanticSignal]struct{}, len(in))
	out := make([]SemanticSignal, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func validateScope(s authz.RepositoryScope) bool {
	return len(s.TenantID) > 0 && len(s.TenantID) <= MaxSemanticPrincipalStr &&
		len(s.RepositoryID) > 0 && len(s.RepositoryID) <= MaxSemanticPrincipalStr
}

func validateFileChange(fc SemanticFileChange, remaining *int) error {
	if model.ValidatePath(fc.Path) != nil {
		return ErrSemanticInvalidArgument
	}
	if fc.HasOldPath {
		if model.ValidatePath(fc.OldPath) != nil {
			return ErrSemanticInvalidArgument
		}
	} else if len(fc.OldPath) != 0 {
		return ErrSemanticInvalidArgument
	}
	switch fc.Kind {
	case SemanticChangeModify, SemanticChangeAdd, SemanticChangeDelete, SemanticChangeRename, SemanticChangeMode, SemanticChangeSymlink:
	default:
		return ErrSemanticInvalidArgument
	}
	if fc.Kind == SemanticChangeRename && !fc.HasOldPath {
		return ErrSemanticInvalidArgument
	}
	if len(fc.DeclaredLabels) > MaxSemanticLabels {
		return ErrSemanticResourceExhausted
	}
	for _, lbl := range fc.DeclaredLabels {
		if !validPolicyTag(lbl) {
			return ErrSemanticInvalidArgument
		}
	}
	if len(fc.OldContent) > MaxSemanticFileBytes || len(fc.NewContent) > MaxSemanticFileBytes {
		return ErrSemanticResourceExhausted
	}
	need := len(fc.OldContent) + len(fc.NewContent)
	if need > *remaining {
		return ErrSemanticResourceExhausted
	}
	*remaining -= need
	return nil
}

func (e *SemanticPolicyEvaluator) assessFile(fc SemanticFileChange) SemanticFileAssessment {
	claimedSafe, explicitAmbiguous := hasAdvisorySafeOrCommentClaim(fc.DeclaredLabels)
	var category SemanticCategory
	var signals []SemanticSignal

	if fc.Kind != SemanticChangeModify || fc.OldExecutable != fc.NewExecutable {
		category = SemanticCategoryStandardCode
		signals = append(signals, SignalNonModifyChange)
	} else {
		ext := strings.ToLower(path.Ext(string(fc.Path)))
		switch ext {
		case ".go":
			category, signals = classifyGoModify(fc.OldContent, fc.NewContent)
		case ".json":
			category, signals = classifyJSONModify(fc.OldContent, fc.NewContent)
		default:
			category, signals = classifyUnparsedModify(fc.OldContent, fc.NewContent)
		}
	}

	// Untrusted advisory claims that mismatch actual verified classification or
	// explicitly flag ambiguity escalate to stronger review.
	if explicitAmbiguous || (claimedSafe && category != SemanticCategorySafeFormatting && category != SemanticCategorySafeCommentOnly) {
		category = SemanticCategoryAmbiguousOrAdversarial
		signals = append(signals, SignalAdvisoryClaimMismatch)
	}

	var tier SemanticReviewTier
	switch category {
	case SemanticCategorySafeFormatting, SemanticCategorySafeCommentOnly:
		tier = SemanticTierSafe
	case SemanticCategoryStandardCode:
		tier = SemanticTierStandard
	case SemanticCategoryAmbiguousOrAdversarial:
		tier = SemanticTierStrongerReview
	default:
		tier = SemanticTierStandard
	}
	return SemanticFileAssessment{
		PathDigest: sha256.Sum256(fc.Path),
		Tier:       tier,
		Category:   category,
		Signals:    dedupSignals(signals),
	}
}

// Evaluate conservatively classifies all changed files, applies sensitive-path
// owner/specialist rules, and escalates ambiguous or adversarial comment claims.
func (e *SemanticPolicyEvaluator) Evaluate(ctx context.Context, req SemanticEvaluationRequest) (SemanticEvaluation, error) {
	if e == nil || ctx == nil || ctx.Err() != nil {
		return SemanticEvaluation{}, ErrSemanticDenied
	}
	if !validateScope(req.Scope) || req.SourceDigest == ([32]byte{}) || req.BaseDigest == ([32]byte{}) || len(req.Files) == 0 {
		return SemanticEvaluation{}, ErrSemanticInvalidArgument
	}
	if len(req.Files) > MaxSemanticFiles {
		return SemanticEvaluation{}, ErrSemanticResourceExhausted
	}
	remainingBytes := MaxSemanticTotalBytes
	for _, fc := range req.Files {
		if ctx.Err() != nil {
			return SemanticEvaluation{}, ErrSemanticDenied
		}
		if err := validateFileChange(fc, &remainingBytes); err != nil {
			return SemanticEvaluation{}, err
		}
	}

	ownerSet := make(map[string]struct{})
	specSet := make(map[string]struct{})
	addTags := func(dst map[string]struct{}, items []string) error {
		for _, item := range items {
			if _, exists := dst[item]; exists {
				continue
			}
			if len(dst) >= MaxSemanticRequiredTags {
				return ErrSemanticResourceExhausted
			}
			dst[item] = struct{}{}
		}
		return nil
	}
	var allSignals []SemanticSignal
	assessments := make([]SemanticFileAssessment, 0, len(req.Files))

	overallTier := SemanticTierSafe
	overallCategory := SemanticCategorySafeFormatting
	hasSensitive := false
	hasAdversarial := false
	hasStandard := false
	hasCommentSafe := false
	minReviewers := e.safeMin
	sensitiveMin := uint32(0)
	requireOwner := false

	for _, fc := range req.Files {
		if ctx.Err() != nil {
			return SemanticEvaluation{}, ErrSemanticDenied
		}
		fa := e.assessFile(fc)

		ownersP, specsP, minP, matchedP := e.matchSensitiveRules(fc.Path)
		var ownersO, specsO []string
		var minO uint32
		var matchedO bool
		if fc.HasOldPath {
			ownersO, specsO, minO, matchedO = e.matchSensitiveRules(fc.OldPath)
		}
		if matchedP || matchedO {
			hasSensitive = true
			requireOwner = true
			if err := addTags(ownerSet, ownersP); err != nil {
				return SemanticEvaluation{}, err
			}
			if err := addTags(ownerSet, ownersO); err != nil {
				return SemanticEvaluation{}, err
			}
			if err := addTags(specSet, specsP); err != nil {
				return SemanticEvaluation{}, err
			}
			if err := addTags(specSet, specsO); err != nil {
				return SemanticEvaluation{}, err
			}
			sensitiveMin = max(sensitiveMin, max(minP, minO))
			fa.Signals = dedupSignals(append(fa.Signals, SignalSensitivePath))
			if fa.Tier < SemanticTierSensitive {
				fa.Tier = SemanticTierSensitive
				fa.Category = SemanticCategorySensitivePath
			}
		}

		switch fa.Category {
		case SemanticCategoryAmbiguousOrAdversarial:
			hasAdversarial = true
		case SemanticCategoryStandardCode:
			hasStandard = true
		case SemanticCategorySafeCommentOnly:
			hasCommentSafe = true
		}
		if fa.Tier > overallTier {
			overallTier = fa.Tier
		}
		allSignals = append(allSignals, fa.Signals...)
		assessments = append(assessments, fa)
	}

	if hasStandard {
		minReviewers = max(minReviewers, e.standardMin)
		if e.standardOwner {
			requireOwner = true
		}
	}
	if hasSensitive {
		minReviewers = max(minReviewers, sensitiveMin)
	}
	if hasAdversarial {
		requireOwner = true
		if err := addTags(specSet, []string{"security"}); err != nil {
			return SemanticEvaluation{}, err
		}
		minReviewers = max(minReviewers, e.adversarialMin)
		if hasSensitive {
			minReviewers = max(minReviewers, sensitiveMin+1)
		}
		overallTier = SemanticTierStrongerReview
		overallCategory = SemanticCategoryAmbiguousOrAdversarial
	} else if hasSensitive {
		overallTier = SemanticTierSensitive
		overallCategory = SemanticCategorySensitivePath
	} else if hasStandard {
		overallTier = SemanticTierStandard
		overallCategory = SemanticCategoryStandardCode
	} else if hasCommentSafe {
		overallTier = SemanticTierSafe
		overallCategory = SemanticCategorySafeCommentOnly
	}

	ownersNorm := sortedMapKeys(ownerSet)
	specsNorm := sortedMapKeys(specSet)
	allowFastTrack := overallTier == SemanticTierSafe && !hasSensitive && !hasAdversarial && !hasStandard

	return SemanticEvaluation{
		Scope:         req.Scope,
		PolicyVersion: req.PolicyVersion,
		SourceDigest:  req.SourceDigest,
		BaseDigest:    req.BaseDigest,
		Requirements: SemanticReviewRequirements{
			Tier:                    overallTier,
			Category:                overallCategory,
			MinIndependentReviewers: minReviewers,
			RequireOwner:            requireOwner,
			RequiredOwners:          ownersNorm,
			RequiredSpecialists:     specsNorm,
			RequireFullDiffAudit:    hasAdversarial,
			AllowFastTrack:          allowFastTrack,
		},
		Signals:         dedupSignals(allSignals),
		FileAssessments: assessments,
	}, nil
}

// EvaluateWithAuthz enforces IAM-03 directory policy inheritance (via PathPolicyEngine)
// before classifying paths, returning a uniform non-enumerating denial on hidden/denied paths.
func (e *SemanticPolicyEvaluator) EvaluateWithAuthz(ctx context.Context, engine *authz.PathPolicyEngine, identity authz.Identity, req SemanticEvaluationRequest) (SemanticEvaluation, error) {
	if e == nil || engine == nil || ctx == nil || ctx.Err() != nil {
		return SemanticEvaluation{}, ErrSemanticDenied
	}
	if !validateScope(req.Scope) || req.SourceDigest == ([32]byte{}) || req.BaseDigest == ([32]byte{}) || len(req.Files) == 0 {
		return SemanticEvaluation{}, ErrSemanticInvalidArgument
	}
	if len(req.Files) > MaxSemanticFiles {
		return SemanticEvaluation{}, ErrSemanticResourceExhausted
	}
	// Check path/metadata authorization in bounded batches matching PathPolicyEngine limits.
	batch := make([]authz.SourcePathAccess, 0, min(len(req.Files)*2, authz.MaxSourceAccessPaths))
	batchBytes := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		dec, err := engine.EvaluateSourceAccess(ctx, identity, req.Scope, req.PolicyVersion, authz.SourceAccess{
			Paths:        batch,
			ReadMetadata: true,
		})
		if err != nil || !dec.Allowed || dec.PolicyVersion != req.PolicyVersion {
			return ErrSemanticDenied
		}
		batch = batch[:0]
		batchBytes = 0
		return nil
	}
	addCheck := func(p []byte) error {
		if model.ValidatePath(p) != nil {
			return ErrSemanticInvalidArgument
		}
		if len(batch)+1 > authz.MaxSourceAccessPaths || batchBytes+len(p) > authz.MaxSourceAccessBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		batch = append(batch, authz.SourcePathAccess{
			Selection: authz.PathSelector{Path: p},
			Action:    authz.PathRead,
		})
		batchBytes += len(p)
		return nil
	}
	for _, fc := range req.Files {
		if err := addCheck(fc.Path); err != nil {
			return SemanticEvaluation{}, err
		}
		if fc.HasOldPath {
			if err := addCheck(fc.OldPath); err != nil {
				return SemanticEvaluation{}, err
			}
		}
	}
	if err := flush(); err != nil {
		return SemanticEvaluation{}, err
	}
	return e.Evaluate(ctx, req)
}

func validSemanticPrincipal(p authz.PrincipalID) bool {
	if len(p.Issuer) == 0 || len(p.Issuer) > MaxSemanticPrincipalStr ||
		len(p.Subject) == 0 || len(p.Subject) > MaxSemanticPrincipalStr {
		return false
	}
	switch p.Class {
	case authz.Human, authz.BuildJob, authz.ModelWorker, authz.ServiceAccount:
		return true
	default:
		return false
	}
}

// VerifyApprovals checks independent non-author approvals against eval's semantic
// requirements, deduplicating multiple approvals from the same reviewer principal.
func VerifyApprovals(ctx context.Context, eval SemanticEvaluation, approvals []SemanticApprovalInput) (SemanticApprovalOutcome, error) {
	if ctx == nil || ctx.Err() != nil {
		return SemanticApprovalOutcome{}, ErrSemanticDenied
	}
	if !validateScope(eval.Scope) || eval.SourceDigest == ([32]byte{}) || eval.BaseDigest == ([32]byte{}) ||
		eval.Requirements.MinIndependentReviewers == 0 {
		return SemanticApprovalOutcome{}, ErrSemanticInvalidArgument
	}
	if len(approvals) > MaxSemanticFiles {
		return SemanticApprovalOutcome{}, ErrSemanticResourceExhausted
	}

	coveredOwners := make(map[string]bool, len(eval.Requirements.RequiredOwners))
	for _, o := range eval.Requirements.RequiredOwners {
		coveredOwners[o] = false
	}
	coveredSpecs := make(map[string]bool, len(eval.Requirements.RequiredSpecialists))
	for _, s := range eval.Requirements.RequiredSpecialists {
		coveredSpecs[s] = false
	}

	type effectiveDecision struct {
		approvalID  string
		decision    SemanticApprovalDecision
		owners      []string
		specialists []string
	}
	latest := make(map[authz.PrincipalID]effectiveDecision)

	for _, ap := range approvals {
		if ctx.Err() != nil {
			return SemanticApprovalOutcome{}, ErrSemanticDenied
		}
		if ap.ApprovalID == "" || !validPolicyTag(ap.ApprovalID) || !validSemanticPrincipal(ap.Reviewer) || !validSemanticPrincipal(ap.Author) {
			return SemanticApprovalOutcome{}, ErrSemanticInvalidArgument
		}
		switch ap.Decision {
		case SemanticDecisionApprove, SemanticDecisionRequestChanges, SemanticDecisionAbstain:
		default:
			return SemanticApprovalOutcome{}, ErrSemanticInvalidArgument
		}
		owners, err := normalizeStringList(ap.Owners)
		if err != nil {
			return SemanticApprovalOutcome{}, err
		}
		specs, err := normalizeStringList(ap.Specialists)
		if err != nil {
			return SemanticApprovalOutcome{}, err
		}
		if ap.Revoked || ap.Scope != eval.Scope || ap.PolicyVersion != eval.PolicyVersion ||
			ap.SourceDigest != eval.SourceDigest || ap.BaseDigest != eval.BaseDigest {
			continue
		}
		if ap.Reviewer == ap.Author {
			continue
		}
		latest[ap.Reviewer] = effectiveDecision{
			approvalID:  ap.ApprovalID,
			decision:    ap.Decision,
			owners:      owners,
			specialists: specs,
		}
	}

	var applicable []string
	independentApprovers := 0
	hasAnyOwner := false
	blocking := false
	for _, eff := range latest {
		switch eff.decision {
		case SemanticDecisionRequestChanges:
			blocking = true
		case SemanticDecisionApprove:
			independentApprovers++
			applicable = append(applicable, eff.approvalID)
			if len(eff.owners) > 0 {
				hasAnyOwner = true
			}
			for _, o := range eff.owners {
				if _, wanted := coveredOwners[o]; wanted {
					coveredOwners[o] = true
				}
			}
			for _, s := range eff.specialists {
				if _, wanted := coveredSpecs[s]; wanted {
					coveredSpecs[s] = true
				}
			}
		case SemanticDecisionAbstain:
		}
	}
	slices.Sort(applicable)

	var missingOwners []string
	for o, ok := range coveredOwners {
		if !ok {
			missingOwners = append(missingOwners, o)
		}
	}
	slices.Sort(missingOwners)

	var missingSpecs []string
	for s, ok := range coveredSpecs {
		if !ok {
			missingSpecs = append(missingSpecs, s)
		}
	}
	slices.Sort(missingSpecs)

	var missingRev uint32
	if uint32(independentApprovers) < eval.Requirements.MinIndependentReviewers {
		missingRev = eval.Requirements.MinIndependentReviewers - uint32(independentApprovers)
	}
	if eval.Requirements.RequireOwner && len(eval.Requirements.RequiredOwners) == 0 && !hasAnyOwner {
		missingOwners = append(missingOwners, "owner")
	}
	ownerSatisfied := len(missingOwners) == 0

	satisfied := !blocking && missingRev == 0 && ownerSatisfied && len(missingSpecs) == 0
	return SemanticApprovalOutcome{
		Satisfied:            satisfied,
		IndependentApprovers: independentApprovers,
		ApplicableApprovals:  applicable,
		MissingReviewers:     missingRev,
		MissingOwners:        missingOwners,
		MissingSpecialists:   missingSpecs,
		BlockingChanges:      blocking,
	}, nil
}

func sortedMapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
