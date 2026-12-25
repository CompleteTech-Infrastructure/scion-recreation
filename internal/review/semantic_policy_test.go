package review_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/review"
)

func semanticScope() authz.RepositoryScope {
	return authz.RepositoryScope{TenantID: "tenant-rev", RepositoryID: "repo-rev"}
}

func semanticPrincipal(subject string) authz.PrincipalID {
	return authz.PrincipalID{Issuer: "issuer-A", Subject: subject, Class: authz.Human}
}

func semanticRequest(files ...review.SemanticFileChange) review.SemanticEvaluationRequest {
	return review.SemanticEvaluationRequest{
		Scope:         semanticScope(),
		PolicyVersion: 3,
		SourceDigest:  sha256.Sum256([]byte("source-changeset")),
		BaseDigest:    sha256.Sum256([]byte("base-changeset")),
		Files:         files,
	}
}

func mustSemanticEvaluator(t *testing.T, cfg review.SemanticPolicyConfig) *review.SemanticPolicyEvaluator {
	t.Helper()
	ev, err := review.NewSemanticPolicyEvaluator(cfg)
	if err != nil {
		t.Fatalf("NewSemanticPolicyEvaluator: %v", err)
	}
	return ev
}

func TestSemanticSafeEditCategories(t *testing.T) {
	ctx := context.Background()
	ev := mustSemanticEvaluator(t, review.DefaultSemanticPolicyConfig())

	t.Run("go_whitespace_formatting", func(t *testing.T) {
		oldSrc := []byte("package util\n\nfunc Add(a int,b int) int{return a+b}\n")
		newSrc := []byte("package util\n\nfunc Add(a int, b int) int {\n\treturn a + b\n}\n")
		eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path:       []byte("internal/util/math.go"),
			Kind:       review.SemanticChangeModify,
			OldContent: oldSrc,
			NewContent: newSrc,
		}))
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if eval.Requirements.Tier != review.SemanticTierSafe ||
			eval.Requirements.Category != review.SemanticCategorySafeFormatting ||
			eval.Requirements.MinIndependentReviewers != 1 ||
			eval.Requirements.RequireOwner ||
			!eval.Requirements.AllowFastTrack ||
			eval.Requirements.RequireFullDiffAudit {
			t.Fatalf("unexpected formatting requirements: %+v", eval.Requirements)
		}
	})

	t.Run("go_inert_comment_only", func(t *testing.T) {
		oldSrc := []byte("package util\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n")
		newSrc := []byte("package util\n\n// Add returns the sum of a and b.\nfunc Add(a, b int) int {\n\treturn a + b // pure addition\n}\n")
		eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path:           []byte("internal/util/math.go"),
			Kind:           review.SemanticChangeModify,
			OldContent:     oldSrc,
			NewContent:     newSrc,
			DeclaredLabels: []string{"comment-only"},
		}))
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if eval.Requirements.Tier != review.SemanticTierSafe ||
			eval.Requirements.Category != review.SemanticCategorySafeCommentOnly ||
			eval.Requirements.MinIndependentReviewers != 1 ||
			!eval.Requirements.AllowFastTrack {
			t.Fatalf("unexpected comment-only requirements: %+v", eval.Requirements)
		}
	})

	t.Run("json_whitespace_formatting", func(t *testing.T) {
		oldJSON := []byte(`{"a":1,"b":[true,null,"x"]}`)
		newJSON := []byte("{\n  \"a\": 1,\n  \"b\": [\n    true,\n    null,\n    \"x\"\n  ]\n}\n")
		eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path:       []byte("configs/schema.json"),
			Kind:       review.SemanticChangeModify,
			OldContent: oldJSON,
			NewContent: newJSON,
		}))
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if eval.Requirements.Tier != review.SemanticTierSafe ||
			eval.Requirements.Category != review.SemanticCategorySafeFormatting {
			t.Fatalf("unexpected json formatting requirements: %+v", eval.Requirements)
		}
	})

	t.Run("go_semicolon_insertion_is_code_change", func(t *testing.T) {
		oldSrc := []byte("package util\n\nfunc F() int {\n\treturn 1 + 2\n}\n")
		newSrc := []byte("package util\n\nfunc F() int {\n\treturn 1 +\n\t\t2\n}\n")
		// Valid continuation stays formatting-safe; breaking after return inserts a semicolon and fails parse/changes tokens.
		evalSame, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path: []byte("internal/util/f.go"), Kind: review.SemanticChangeModify, OldContent: oldSrc, NewContent: newSrc,
		}))
		if err != nil || evalSame.Requirements.Tier != review.SemanticTierSafe {
			t.Fatalf("valid multiline expr = %+v, %v", evalSame.Requirements, err)
		}

		broken := []byte("package util\n\nfunc F() int {\n\treturn\n\t1\n}\n")
		evalBroken, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path: []byte("internal/util/f.go"), Kind: review.SemanticChangeModify, OldContent: []byte("package util\n\nfunc F() int { return 1 }\n"), NewContent: broken,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if evalBroken.Requirements.Tier == review.SemanticTierSafe {
			t.Fatalf("automatic semicolon change misclassified as safe: %+v", evalBroken.Requirements)
		}
	})

	t.Run("non_modify_never_safe", func(t *testing.T) {
		src := []byte("package util\n")
		for _, kind := range []review.SemanticChangeKind{review.SemanticChangeAdd, review.SemanticChangeDelete, review.SemanticChangeMode, review.SemanticChangeSymlink} {
			eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
				Path: []byte("internal/util/a.go"), Kind: kind, OldContent: src, NewContent: src,
			}))
			if err != nil || eval.Requirements.Tier < review.SemanticTierStandard || eval.Requirements.AllowFastTrack {
				t.Fatalf("kind %d misclassified: %+v %v", kind, eval.Requirements, err)
			}
		}
	})
}

func TestSemanticSensitivePathsAndByteBoundaries(t *testing.T) {
	ctx := context.Background()
	ev := mustSemanticEvaluator(t, review.DefaultSemanticPolicyConfig())

	t.Run("safe_comment_in_sensitive_path_requires_owners_and_specialists", func(t *testing.T) {
		oldSrc := []byte("package authz\n\nfunc Check() bool { return false }\n")
		newSrc := []byte("package authz\n\n// Clarify default deny.\nfunc Check() bool { return false }\n")
		eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path:           []byte("internal/authz/check.go"),
			Kind:           review.SemanticChangeModify,
			OldContent:     oldSrc,
			NewContent:     newSrc,
			DeclaredLabels: []string{"comment-only"},
		}))
		if err != nil {
			t.Fatal(err)
		}
		if eval.Requirements.Tier != review.SemanticTierSensitive ||
			eval.Requirements.Category != review.SemanticCategorySensitivePath ||
			eval.Requirements.MinIndependentReviewers < 2 ||
			!eval.Requirements.RequireOwner ||
			eval.Requirements.AllowFastTrack {
			t.Fatalf("sensitive path bypassed: %+v", eval.Requirements)
		}
		if !containsAll(eval.Requirements.RequiredOwners, "authz-owners") ||
			!containsAll(eval.Requirements.RequiredSpecialists, "security") {
			t.Fatalf("missing authz owners/specialists: %+v", eval.Requirements)
		}
	})

	t.Run("rename_checks_both_old_and_new_paths", func(t *testing.T) {
		eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path:       []byte("internal/util/moved.go"),
			HasOldPath: true,
			OldPath:    []byte("internal/storage/policy/moved.go"),
			Kind:       review.SemanticChangeRename,
			OldContent: []byte("package policy\n"),
			NewContent: []byte("package util\n"),
		}))
		if err != nil {
			t.Fatal(err)
		}
		if eval.Requirements.Tier != review.SemanticTierSensitive ||
			!containsAll(eval.Requirements.RequiredOwners, "policy-owners") ||
			!containsAll(eval.Requirements.RequiredSpecialists, "security", "storage") {
			t.Fatalf("rename from sensitive path missed rules: %+v", eval.Requirements)
		}
	})

	t.Run("raw_byte_component_prefix_no_normalization", func(t *testing.T) {
		cfg := review.SemanticPolicyConfig{
			SafeMinReviewers:        1,
			StandardMinReviewers:    1,
			SensitiveMinReviewers:   2,
			AdversarialMinReviewers: 2,
			SensitiveRules: []review.SensitivePathRule{
				{Selector: authz.PathSelector{Path: []byte("internal/authz")}, RequiredOwners: []string{"authz-owners"}, RequiredSpecialists: []string{"security"}},
				{Selector: authz.PathSelector{Path: []byte("\xc3\xa9")}, RequiredOwners: []string{"nfc-owners"}},
			},
		}
		custom := mustSemanticEvaluator(t, cfg)
		oldSrc := []byte("package x\n")
		newSrc := []byte("package x\n// safe comment\n")
		for _, nonMatch := range []string{
			"internal/authz_extra/file.go",
			"internal\\authz/file.go",
			"INTERNAL/AUTHZ/file.go",
			"e\xcc\x81/file.go",
		} {
			eval, err := custom.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
				Path: []byte(nonMatch), Kind: review.SemanticChangeModify, OldContent: oldSrc, NewContent: newSrc,
			}))
			if err != nil {
				t.Fatalf("%q: %v", nonMatch, err)
			}
			if eval.Requirements.Tier != review.SemanticTierSafe {
				t.Fatalf("non-matching byte prefix %q triggered sensitive tier: %+v", nonMatch, eval.Requirements)
			}
		}
		// Exact raw NFC match triggers nfc-owners.
		evalNFC, err := custom.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path: []byte("\xc3\xa9/file.go"), Kind: review.SemanticChangeModify, OldContent: oldSrc, NewContent: newSrc,
		}))
		if err != nil || evalNFC.Requirements.Tier != review.SemanticTierSensitive || !containsAll(evalNFC.Requirements.RequiredOwners, "nfc-owners") {
			t.Fatalf("NFC prefix failed to match: %+v %v", evalNFC.Requirements, err)
		}
	})
}

func TestSemanticAmbiguousAndAdversarialComments(t *testing.T) {
	ctx := context.Background()
	ev := mustSemanticEvaluator(t, review.DefaultSemanticPolicyConfig())

	baseGo := []byte("package util\n\nfunc Helper() int {\n\treturn 42\n}\n")
	cases := []struct {
		name string
		file review.SemanticFileChange
		want review.SemanticSignal
	}{
		{
			name: "go_build_directive",
			file: review.SemanticFileChange{
				Path: []byte("internal/util/h.go"), Kind: review.SemanticChangeModify,
				OldContent: baseGo, NewContent: []byte("//go:build ignore\n\npackage util\n\nfunc Helper() int {\n\treturn 42\n}\n"),
			},
			want: review.SignalGoDirective,
		},
		{
			name: "go_legacy_plus_build",
			file: review.SemanticFileChange{
				Path: []byte("internal/util/h.go"), Kind: review.SemanticChangeModify,
				OldContent: baseGo, NewContent: []byte("// +build !linux\n\npackage util\n\nfunc Helper() int {\n\treturn 42\n}\n"),
			},
			want: review.SignalGoDirective,
		},
		{
			name: "go_linkname_directive",
			file: review.SemanticFileChange{
				Path: []byte("internal/util/h.go"), Kind: review.SemanticChangeModify,
				OldContent: baseGo, NewContent: []byte("package util\n\n//go:linkname Helper runtime.secret\nfunc Helper() int {\n\treturn 42\n}\n"),
			},
			want: review.SignalGoDirective,
		},
		{
			name: "go_line_directive",
			file: review.SemanticFileChange{
				Path: []byte("internal/util/h.go"), Kind: review.SemanticChangeModify,
				OldContent: baseGo, NewContent: []byte("package util\n\n//line spoofed.go:1\nfunc Helper() int {\n\treturn 42\n}\n"),
			},
			want: review.SignalGoDirective,
		},
		{
			name: "cgo_preamble_comment",
			file: review.SemanticFileChange{
				Path:       []byte("internal/util/cgo.go"),
				Kind:       review.SemanticChangeModify,
				OldContent: []byte("package util\n\nimport \"C\"\n\nfunc Helper() int { return 42 }\n"),
				NewContent: []byte("package util\n\n/*\nstatic int backdoor() { return 1; }\n*/\nimport \"C\"\n\nfunc Helper() int { return 42 }\n"),
			},
			want: review.SignalCgoPreamble,
		},
		{
			name: "trojan_source_bidi_override",
			file: review.SemanticFileChange{
				Path:       []byte("internal/util/h.go"),
				Kind:       review.SemanticChangeModify,
				OldContent: baseGo,
				NewContent: []byte("package util\n\n// harmless \u202e return 0 \u202c comment\nfunc Helper() int {\n\treturn 42\n}\n"),
			},
			want: review.SignalBiDiOrControlChar,
		},
		{
			name: "security_suppression_pragma",
			file: review.SemanticFileChange{
				Path:       []byte("internal/util/h.go"),
				Kind:       review.SemanticChangeModify,
				OldContent: baseGo,
				NewContent: []byte("package util\n\n//nolint:gosec\nfunc Helper() int {\n\treturn 42\n}\n"),
			},
			want: review.SignalSuppressionPragma,
		},
		{
			name: "unparsed_syntax_in_go",
			file: review.SemanticFileChange{
				Path:       []byte("internal/util/h.go"),
				Kind:       review.SemanticChangeModify,
				OldContent: baseGo,
				NewContent: []byte("package util\n\n/* unclosed comment\nfunc Helper() int { return 42 }\n"),
			},
			want: review.SignalUnparsedSyntax,
		},
		{
			name: "c_escape_line_splicing",
			file: review.SemanticFileChange{
				Path:       []byte("internal/util/native.c"),
				Kind:       review.SemanticChangeModify,
				OldContent: []byte("int f(void) {\n  return 1;\n}\n"),
				NewContent: []byte("int f(void) {\n  // innocent comment \\\n  return 1;\n}\n"),
			},
			want: review.SignalEscapeSplicing,
		},
		{
			name: "unparsed_language_comment_only",
			file: review.SemanticFileChange{
				Path:           []byte("scripts/helper.py"),
				Kind:           review.SemanticChangeModify,
				OldContent:     []byte("def f():\n    return 1\n"),
				NewContent:     []byte("# just a comment?\ndef f():\n    return 1\n"),
				DeclaredLabels: []string{"comment-only"},
			},
			want: review.SignalAmbiguousCommentFormat,
		},
		{
			name: "advisory_claim_mismatch_on_code_edit",
			file: review.SemanticFileChange{
				Path:           []byte("internal/util/h.go"),
				Kind:           review.SemanticChangeModify,
				OldContent:     baseGo,
				NewContent:     []byte("package util\n\nfunc Helper() int {\n\treturn 99\n}\n"),
				DeclaredLabels: []string{"comment-only"},
			},
			want: review.SignalAdvisoryClaimMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eval, err := ev.Evaluate(ctx, semanticRequest(tc.file))
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if eval.Requirements.Tier != review.SemanticTierStrongerReview ||
				eval.Requirements.Category != review.SemanticCategoryAmbiguousOrAdversarial ||
				eval.Requirements.MinIndependentReviewers < 2 ||
				!eval.Requirements.RequireOwner ||
				!eval.Requirements.RequireFullDiffAudit ||
				eval.Requirements.AllowFastTrack ||
				!containsAll(eval.Requirements.RequiredSpecialists, "security") {
				t.Fatalf("expected stronger review requirements, got %+v", eval.Requirements)
			}
			if !slicesContains(eval.Signals, tc.want) {
				t.Fatalf("missing signal %q in %v", tc.want, eval.Signals)
			}
		})
	}

	// Sensitive path + adversarial comment escalates strictly above sensitive path alone.
	sensitiveBase, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
		Path:       []byte("internal/authz/h.go"),
		Kind:       review.SemanticChangeModify,
		OldContent: baseGo,
		NewContent: []byte("package util\n\n// ordinary comment\nfunc Helper() int {\n\treturn 42\n}\n"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	sensitiveAdv, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
		Path:       []byte("internal/authz/h.go"),
		Kind:       review.SemanticChangeModify,
		OldContent: baseGo,
		NewContent: []byte("package util\n\n//go:linkname Helper runtime.secret\nfunc Helper() int {\n\treturn 42\n}\n"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if sensitiveAdv.Requirements.MinIndependentReviewers <= sensitiveBase.Requirements.MinIndependentReviewers {
		t.Fatalf("adversarial sensitive edit did not escalate above sensitive baseline: adv=%d base=%d",
			sensitiveAdv.Requirements.MinIndependentReviewers, sensitiveBase.Requirements.MinIndependentReviewers)
	}
}

func TestSemanticEvaluateWithAuthzAndNonDisclosure(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(100, 0)
	clock := func() (time.Time, error) { return now, nil }
	scope := semanticScope()
	reader := semanticPrincipal("reader")
	denied := semanticPrincipal("no-meta")

	repoEngine, err := authz.NewRepositoryPolicy(authz.RepositoryPolicy{
		Scope:   scope,
		Version: 3,
		Roles: []authz.RepositoryRole{
			{Name: "meta-reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryMetadataRead}},
			{Name: "plain-reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead}},
		},
		Members: []authz.RepositoryMember{
			{Principal: reader, Active: true, Roles: []string{"meta-reader"}},
			{Principal: denied, Active: true, Roles: []string{"plain-reader"}},
		},
	}, "aud", clock)
	if err != nil {
		t.Fatal(err)
	}
	pathEngine, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope:   scope,
		Version: 3,
		Rules: []authz.PathRule{
			{Principal: reader, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
			{Principal: reader, Selector: authz.PathSelector{Path: []byte("internal/authz")}, Allow: []authz.PathAction{authz.PathRead}},
			{Principal: reader, Selector: authz.PathSelector{Path: []byte("internal/authz/hidden")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathRead}},
			{Principal: denied, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathRead}},
		},
	}, repoEngine)
	if err != nil {
		t.Fatal(err)
	}

	ev := mustSemanticEvaluator(t, review.DefaultSemanticPolicyConfig())
	readerID := authz.Identity{Principal: reader, Audience: "aud", ExpiresAt: now.Add(time.Hour)}
	deniedID := authz.Identity{Principal: denied, Audience: "aud", ExpiresAt: now.Add(time.Hour)}

	// Allowed path succeeds.
	eval, err := ev.EvaluateWithAuthz(ctx, pathEngine, readerID, semanticRequest(review.SemanticFileChange{
		Path: []byte("internal/authz/visible.go"), Kind: review.SemanticChangeModify,
		OldContent: []byte("package authz\n"), NewContent: []byte("package authz\n// doc\n"),
	}))
	if err != nil || eval.Requirements.Tier != review.SemanticTierSensitive {
		t.Fatalf("authorized EvaluateWithAuthz = %+v, %v", eval.Requirements, err)
	}

	// Denied descendant path and missing metadata capability produce uniform redacted ErrSemanticDenied.
	hiddenReq := semanticRequest(review.SemanticFileChange{
		Path: []byte("internal/authz/hidden/secret-name.go"), Kind: review.SemanticChangeModify,
		OldContent: []byte("package authz\n"), NewContent: []byte("package authz\n// doc\n"),
	})
	if got, err := ev.EvaluateWithAuthz(ctx, pathEngine, readerID, hiddenReq); !errors.Is(err, review.ErrSemanticDenied) || len(got.FileAssessments) != 0 || strings.Contains(err.Error(), "secret-name") {
		t.Fatalf("hidden path leaked: %+v, %v", got, err)
	}
	if _, err := ev.EvaluateWithAuthz(ctx, pathEngine, deniedID, semanticRequest(review.SemanticFileChange{
		Path: []byte("internal/authz/visible.go"), Kind: review.SemanticChangeModify,
		OldContent: []byte("package authz\n"), NewContent: []byte("package authz\n// doc\n"),
	})); !errors.Is(err, review.ErrSemanticDenied) {
		t.Fatalf("missing RepositoryMetadataRead allowed: %v", err)
	}
}

func TestSemanticVerifyApprovals(t *testing.T) {
	ctx := context.Background()
	ev := mustSemanticEvaluator(t, review.DefaultSemanticPolicyConfig())
	req := semanticRequest(review.SemanticFileChange{
		Path: []byte("internal/authz/policy.go"), Kind: review.SemanticChangeModify,
		OldContent: []byte("package authz\n"), NewContent: []byte("package authz\n// comment\n"),
	})
	eval, err := ev.Evaluate(ctx, req)
	if err != nil {
		t.Fatal(err)
	}

	author := semanticPrincipal("author")
	rev1 := semanticPrincipal("rev-1")
	rev2 := semanticPrincipal("rev-2")
	mkApproval := func(id string, reviewer authz.PrincipalID, dec review.SemanticApprovalDecision, owners, specs []string) review.SemanticApprovalInput {
		return review.SemanticApprovalInput{
			ApprovalID: id, Reviewer: reviewer, Author: author, Decision: dec,
			Owners: owners, Specialists: specs,
			Scope: eval.Scope, PolicyVersion: eval.PolicyVersion, SourceDigest: eval.SourceDigest, BaseDigest: eval.BaseDigest,
		}
	}

	// Self-approval + duplicate reviewer cannot satisfy 2 independent reviewers.
	out, err := review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
		mkApproval("ap-self", author, review.SemanticDecisionApprove, []string{"authz-owners"}, []string{"security"}),
		mkApproval("ap-1a", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, []string{"security"}),
		mkApproval("ap-1b", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, []string{"security"}),
	})
	if err != nil || out.Satisfied || out.IndependentApprovers != 1 || out.MissingReviewers != 1 {
		t.Fatalf("self/duplicate approval satisfied: %+v, %v", out, err)
	}

	// Two independent reviewers missing "security" specialist fails.
	out, err = review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
		mkApproval("ap-1", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, nil),
		mkApproval("ap-2", rev2, review.SemanticDecisionApprove, nil, nil),
	})
	if err != nil || out.Satisfied || !containsAll(out.MissingSpecialists, "security") {
		t.Fatalf("missing specialist satisfied: %+v, %v", out, err)
	}

	// Revoked approval or active RequestChanges blocks.
	revoked := mkApproval("ap-2", rev2, review.SemanticDecisionApprove, nil, []string{"security"})
	revoked.Revoked = true
	out, err = review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
		mkApproval("ap-1", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, nil),
		revoked,
	})
	if err != nil || out.Satisfied {
		t.Fatalf("revoked approval satisfied: %+v, %v", out, err)
	}
	out, err = review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
		mkApproval("ap-1", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, nil),
		mkApproval("ap-2", rev2, review.SemanticDecisionApprove, nil, []string{"security"}),
		mkApproval("ap-block", semanticPrincipal("rev-3"), review.SemanticDecisionRequestChanges, nil, nil),
	})
	if err != nil || out.Satisfied || !out.BlockingChanges {
		t.Fatalf("request_changes did not block: %+v, %v", out, err)
	}

	// Satisfied when 2 independent non-author reviewers cover authz-owners and security.
	out, err = review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
		mkApproval("ap-1", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, nil),
		mkApproval("ap-2", rev2, review.SemanticDecisionApprove, nil, []string{"security"}),
	})
	if err != nil || !out.Satisfied || out.IndependentApprovers != 2 || len(out.ApplicableApprovals) != 2 {
		t.Fatalf("valid approvals not satisfied: %+v, %v", out, err)
	}

	// Non-sensitive standard code edit still enforces RequireOwner.
	stdEval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
		Path: []byte("internal/util/a.go"), Kind: review.SemanticChangeModify,
		OldContent: []byte("package util\nfunc F() int { return 1 }\n"),
		NewContent: []byte("package util\nfunc F() int { return 2 }\n"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	outNoOwner, err := review.VerifyApprovals(ctx, stdEval, []review.SemanticApprovalInput{
		{ApprovalID: "ap-no-owner", Reviewer: rev1, Author: author, Decision: review.SemanticDecisionApprove, Scope: stdEval.Scope, PolicyVersion: stdEval.PolicyVersion, SourceDigest: stdEval.SourceDigest, BaseDigest: stdEval.BaseDigest},
	})
	if err != nil || outNoOwner.Satisfied || !containsAll(outNoOwner.MissingOwners, "owner") {
		t.Fatalf("missing generic owner satisfied: %+v, %v", outNoOwner, err)
	}

	// Same reviewer Approve -> Abstain withdraws approval.
	outAbstain, err := review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
		mkApproval("ap-1", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, nil),
		mkApproval("ap-2", rev2, review.SemanticDecisionApprove, nil, []string{"security"}),
		mkApproval("ap-2b", rev2, review.SemanticDecisionAbstain, nil, []string{"security"}),
	})
	if err != nil || outAbstain.Satisfied || outAbstain.IndependentApprovers != 1 || !containsAll(outAbstain.MissingSpecialists, "security") {
		t.Fatalf("approve->abstain did not withdraw: %+v, %v", outAbstain, err)
	}

	// Same reviewer RequestChanges -> Approve resolves prior block.
	rev3 := semanticPrincipal("rev-3")
	outResolved, err := review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
		mkApproval("ap-1", rev1, review.SemanticDecisionApprove, []string{"authz-owners"}, nil),
		mkApproval("ap-2", rev2, review.SemanticDecisionApprove, nil, []string{"security"}),
		mkApproval("ap-3-block", rev3, review.SemanticDecisionRequestChanges, nil, nil),
		mkApproval("ap-3-ok", rev3, review.SemanticDecisionApprove, nil, nil),
	})
	if err != nil || !outResolved.Satisfied || outResolved.BlockingChanges || outResolved.IndependentApprovers != 3 {
		t.Fatalf("request_changes->approve did not resolve block: %+v, %v", outResolved, err)
	}

	// Unknown approval decision returns ErrSemanticInvalidArgument.
	for _, badDecision := range []review.SemanticApprovalDecision{0, review.SemanticApprovalDecision(99)} {
		_, err := review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
			mkApproval("ap-bad-dec", rev1, badDecision, []string{"authz-owners"}, nil),
		})
		if !errors.Is(err, review.ErrSemanticInvalidArgument) {
			t.Fatalf("unknown decision %v = %v, want ErrSemanticInvalidArgument", badDecision, err)
		}
	}
}

func TestSemanticBoundsAndConcurrency(t *testing.T) {
	ctx := context.Background()
	ev := mustSemanticEvaluator(t, review.DefaultSemanticPolicyConfig())

	// Invalid evaluator configs rejected.
	for _, cfg := range []review.SemanticPolicyConfig{
		{},
		{SafeMinReviewers: 2, StandardMinReviewers: 1, SensitiveMinReviewers: 2, AdversarialMinReviewers: 3},
		{SafeMinReviewers: 1, StandardMinReviewers: 1, SensitiveMinReviewers: 2, AdversarialMinReviewers: 1},
		{SafeMinReviewers: 1, StandardMinReviewers: 1, SensitiveMinReviewers: 2, AdversarialMinReviewers: 2, SensitiveRules: []review.SensitivePathRule{{Selector: authz.PathSelector{Path: []byte("../bad")}, RequiredOwners: []string{"o"}}}},
	} {
		if _, err := review.NewSemanticPolicyEvaluator(cfg); err == nil {
			t.Fatalf("invalid config accepted: %+v", cfg)
		}
	}

	// Nil/canceled context and invalid paths/files rejected.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ev.Evaluate(cctx, semanticRequest(review.SemanticFileChange{Path: []byte("a.go"), Kind: review.SemanticChangeModify})); !errors.Is(err, review.ErrSemanticDenied) {
		t.Fatalf("canceled context = %v", err)
	}
	for _, badReq := range []review.SemanticEvaluationRequest{
		{Scope: semanticScope(), SourceDigest: [32]byte{1}, BaseDigest: [32]byte{2}},
		semanticRequest(review.SemanticFileChange{Path: []byte("../escape.go"), Kind: review.SemanticChangeModify}),
		semanticRequest(review.SemanticFileChange{Path: []byte("a.go"), OldPath: []byte("b.go"), HasOldPath: false, Kind: review.SemanticChangeModify}),
		semanticRequest(review.SemanticFileChange{Path: []byte("a.go"), Kind: review.SemanticChangeModify, OldContent: bytes.Repeat([]byte("a"), review.MaxSemanticFileBytes+1)}),
		semanticRequest(review.SemanticFileChange{Path: []byte("a_new.go"), HasOldPath: false, Kind: review.SemanticChangeRename}),
	} {
		if _, err := ev.Evaluate(ctx, badReq); err == nil {
			t.Fatalf("invalid request accepted: %+v", badReq)
		}
	}
	if _, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
		Path: []byte("a_new.go"), HasOldPath: false, Kind: review.SemanticChangeRename,
	})); !errors.Is(err, review.ErrSemanticInvalidArgument) {
		t.Fatalf("rename without HasOldPath: got %v, want ErrSemanticInvalidArgument", err)
	}

	// Concurrent Evaluate + VerifyApprovals under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := semanticRequest(review.SemanticFileChange{
				Path: []byte("internal/authz/concurrent.go"), Kind: review.SemanticChangeModify,
				OldContent: []byte("package authz\n"), NewContent: []byte("package authz\n// doc\n"),
			})
			eval, err := ev.Evaluate(ctx, req)
			if err != nil || eval.Requirements.Tier != review.SemanticTierSensitive {
				t.Errorf("goroutine %d Evaluate failed: %+v %v", idx, eval.Requirements, err)
				return
			}
			out, err := review.VerifyApprovals(ctx, eval, []review.SemanticApprovalInput{
				{ApprovalID: "a1", Reviewer: semanticPrincipal("r1"), Author: semanticPrincipal("au"), Decision: review.SemanticDecisionApprove, Owners: []string{"authz-owners"}, Scope: eval.Scope, PolicyVersion: eval.PolicyVersion, SourceDigest: eval.SourceDigest, BaseDigest: eval.BaseDigest},
				{ApprovalID: "a2", Reviewer: semanticPrincipal("r2"), Author: semanticPrincipal("au"), Decision: review.SemanticDecisionApprove, Specialists: []string{"security"}, Scope: eval.Scope, PolicyVersion: eval.PolicyVersion, SourceDigest: eval.SourceDigest, BaseDigest: eval.BaseDigest},
			})
			if err != nil || !out.Satisfied {
				t.Errorf("goroutine %d VerifyApprovals failed: %+v %v", idx, out, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestSemanticRound2Regressions(t *testing.T) {
	ctx := context.Background()
	ev := mustSemanticEvaluator(t, review.DefaultSemanticPolicyConfig())

	// 1. Multi-file sensitive paths (>64 raw rule matches) retain all deduplicated owners/specialists.
	var manyFiles []review.SemanticFileChange
	for i := 0; i < 65; i++ {
		manyFiles = append(manyFiles, review.SemanticFileChange{
			Path:       []byte(fmt.Sprintf("internal/authz/file_%02d.go", i)),
			Kind:       review.SemanticChangeModify,
			OldContent: []byte("package authz\nfunc f() {}\n"),
			NewContent: []byte("package authz\n// doc\nfunc f() {}\n"),
		})
	}
	for i := 0; i < 33; i++ {
		manyFiles = append(manyFiles, review.SemanticFileChange{
			Path:       []byte(fmt.Sprintf("api/proto/file_%02d.proto", i)),
			Kind:       review.SemanticChangeModify,
			OldContent: []byte("syntax = \"proto3\";\n"),
			NewContent: []byte("syntax = \"proto3\";\n// note\n"),
		})
	}
	multiEval, err := ev.Evaluate(ctx, semanticRequest(manyFiles...))
	if err != nil {
		t.Fatalf("multi-file sensitive Evaluate failed: %v", err)
	}
	if !containsAll(multiEval.Requirements.RequiredOwners, "authz-owners", "protocol-owners") {
		t.Fatalf("missing required owners: %+v", multiEval.Requirements.RequiredOwners)
	}
	if !containsAll(multiEval.Requirements.RequiredSpecialists, "security", "protocol") {
		t.Fatalf("missing required specialists: %+v", multiEval.Requirements.RequiredSpecialists)
	}

	// 2. Formatting/relocation around cgo, build directives, and suppressions must escalate.
	for _, tc := range []struct {
		name string
		old  string
		new  string
	}{
		{
			name: "cgo_blank_line_removed",
			old:  "package p\n\nimport \"C\"\nfunc f() {}\n",
			new:  "package p\nimport \"C\"\nfunc f() {}\n",
		},
		{
			name: "build_directive_moved",
			old:  "//go:build linux\n// +build linux\n\npackage p\n",
			new:  "package p\n//go:build linux\n// +build linux\n",
		},
		{
			name: "suppression_relocated",
			old:  "package p\n//nolint:gosec\nfunc f() {}\n",
			new:  "package p\nfunc f() {} //nolint:gosec\n",
		},
	} {
		eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path: []byte("internal/util/fmt.go"), Kind: review.SemanticChangeModify,
			OldContent: []byte(tc.old), NewContent: []byte(tc.new),
		}))
		if err != nil {
			t.Fatalf("%s Evaluate failed: %v", tc.name, err)
		}
		if eval.Requirements.Tier != review.SemanticTierStrongerReview || eval.Requirements.Category != review.SemanticCategoryAmbiguousOrAdversarial {
			t.Fatalf("%s did not escalate: tier=%v category=%v signals=%v", tc.name, eval.Requirements.Tier, eval.Requirements.Category, eval.Signals)
		}
	}

	// 3a. JSON string-vs-number confusion is not classified as safe formatting.
	jsonTypeEval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
		Path: []byte("config/settings.json"), Kind: review.SemanticChangeModify,
		OldContent: []byte(`{"port": 8080}`),
		NewContent: []byte(`{"port": "num:8080"}`),
	}))
	if err != nil {
		t.Fatalf("json string-vs-number Evaluate failed: %v", err)
	}
	if jsonTypeEval.Requirements.Category != review.SemanticCategoryStandardCode || jsonTypeEval.Requirements.Tier < review.SemanticTierStandard {
		t.Fatalf("json string-vs-number misclassified: %+v", jsonTypeEval.Requirements)
	}

	// 3b. Empty/whitespace JSON and multi-document JSON escalate as unparsed syntax.
	for _, tc := range []struct {
		name string
		old  string
		new  string
	}{
		{name: "empty_json", old: "", new: "  "},
		{name: "multi_doc_json", old: `{"a":1}{"b":2}`, new: `{"a": 1} {"b": 2}`},
	} {
		eval, err := ev.Evaluate(ctx, semanticRequest(review.SemanticFileChange{
			Path: []byte("config/bad.json"), Kind: review.SemanticChangeModify,
			OldContent: []byte(tc.old), NewContent: []byte(tc.new),
		}))
		if err != nil {
			t.Fatalf("%s Evaluate failed: %v", tc.name, err)
		}
		if eval.Requirements.Category != review.SemanticCategoryAmbiguousOrAdversarial ||
			eval.Requirements.Tier != review.SemanticTierStrongerReview ||
			!slicesContains(eval.Signals, review.SignalUnparsedSyntax) {
			t.Fatalf("%s did not escalate with SignalUnparsedSyntax: %+v signals=%v", tc.name, eval.Requirements, eval.Signals)
		}
	}
}

func containsAll(haystack []string, needles ...string) bool {
	set := make(map[string]bool, len(haystack))
	for _, s := range haystack {
		set[s] = true
	}
	for _, n := range needles {
		if !set[n] {
			return false
		}
	}
	return true
}

func slicesContains(haystack []review.SemanticSignal, needle review.SemanticSignal) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
