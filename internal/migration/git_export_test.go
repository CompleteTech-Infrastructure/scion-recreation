package migration

import (
	"reflect"
	"slices"
	"testing"
)

// This fixture models claims about a hypothetical export. It neither reads native
// state nor exports Git objects, verifies identities, or authorizes cutover.
type fictionalChange struct {
	id, content, mode, unsupported string
	parents                        []string
}
type fictionalMapping struct{ native, git string }
type fictionalLoss struct{ native, category string }

// compareFictionalManifest expects the caller to provide both fictional sides.
// IDs are opaque labels, not hashes; parent order and file mode are significant.
func compareFictionalManifest(native, exported []fictionalChange, mappings []fictionalMapping) []fictionalLoss {
	var losses []fictionalLoss
	nativeCount := make(map[string]int, len(native))
	for _, n := range native {
		if n.id != "" {
			nativeCount[n.id]++
		}
	}
	exportedCount := make(map[string]int, len(exported))
	for _, e := range exported {
		if e.id != "" {
			exportedCount[e.id]++
		}
	}
	expectedGit := make(map[string]bool, len(mappings))
	for _, m := range mappings {
		if m.native != "" && nativeCount[m.native] > 0 && m.git != "" {
			expectedGit[m.git] = true
		}
	}
	for _, n := range native {
		if n.unsupported != "" {
			losses = append(losses, fictionalLoss{n.id, "unrepresentable"})
		}
		if n.id == "" {
			losses = append(losses, fictionalLoss{n.id, "invalid-id"})
			continue
		}
		if nativeCount[n.id] > 1 {
			losses = append(losses, fictionalLoss{n.id, "duplicate-native"})
			continue
		}
		var targets []string
		for _, m := range mappings {
			if m.native == n.id {
				targets = append(targets, m.git)
			}
		}
		if len(targets) == 0 {
			losses = append(losses, fictionalLoss{n.id, "missing-mapping"})
			continue
		}
		if len(targets) != 1 || targets[0] == "" {
			losses = append(losses, fictionalLoss{n.id, "ambiguous-mapping"})
			continue
		}
		count := 0
		for _, m := range mappings {
			if m.git == targets[0] {
				count++
			}
		}
		if count != 1 {
			losses = append(losses, fictionalLoss{n.id, "ambiguous-mapping"})
			continue
		}
		var matches []fictionalChange
		for _, e := range exported {
			if e.id == targets[0] {
				matches = append(matches, e)
			}
		}
		if len(matches) == 0 {
			losses = append(losses, fictionalLoss{n.id, "missing-export"})
			continue
		}
		if len(matches) != 1 {
			losses = append(losses, fictionalLoss{n.id, "ambiguous-export"})
			continue
		}
		e := matches[0]
		if n.content != e.content {
			losses = append(losses, fictionalLoss{n.id, "content"})
		}
		if n.mode != e.mode {
			losses = append(losses, fictionalLoss{n.id, "mode"})
		}
		var parents []string
		parentsUnresolved := false
		for _, p := range n.parents {
			if p == "" || nativeCount[p] != 1 {
				parentsUnresolved = true
				continue
			}
			var mapped []string
			for _, m := range mappings {
				if m.native == p {
					mapped = append(mapped, m.git)
				}
			}
			if len(mapped) != 1 || mapped[0] == "" {
				parentsUnresolved = true
				continue
			}
			count := 0
			for _, m := range mappings {
				if m.git == mapped[0] {
					count++
				}
			}
			if count != 1 || exportedCount[mapped[0]] != 1 {
				parentsUnresolved = true
				continue
			}
			parents = append(parents, mapped[0])
		}
		if parentsUnresolved || !slices.Equal(parents, e.parents) {
			losses = append(losses, fictionalLoss{n.id, "parents"})
		}
	}
	for _, m := range mappings {
		if m.native == "" || nativeCount[m.native] == 0 {
			losses = append(losses, fictionalLoss{m.native, "orphan-mapping"})
		}
	}
	for _, e := range exported {
		if e.id == "" || !expectedGit[e.id] {
			losses = append(losses, fictionalLoss{e.id, "unexpected-export"})
		}
	}
	return losses
}

func TestFictionalExportManifestComparison(t *testing.T) {
	native := []fictionalChange{{id: "native-a", content: "fictional bytes", mode: "100644"}, {id: "native-b", content: "executable", mode: "100755"}, {id: "native-merge", content: "merged", mode: "120000", parents: []string{"native-a", "native-b"}}}
	mapping := []fictionalMapping{{"native-a", "git-a"}, {"native-b", "git-b"}, {"native-merge", "git-merge"}}
	good := []fictionalChange{{id: "git-a", content: "fictional bytes", mode: "100644"}, {id: "git-b", content: "executable", mode: "100755"}, {id: "git-merge", content: "merged", mode: "120000", parents: []string{"git-a", "git-b"}}}
	if got := compareFictionalManifest(native, good, mapping); len(got) != 0 {
		t.Fatalf("matching claims: %v", got)
	}
	// Root commits with an empty non-nil parents slice match nil native parents.
	emptyParents := append([]fictionalChange(nil), good...)
	emptyParents[0].parents = []string{}
	if got := compareFictionalManifest(native, emptyParents, mapping); len(got) != 0 {
		t.Fatalf("empty root parents slice reported loss: %v", got)
	}
	changed := append([]fictionalChange(nil), good...)
	changed[2].content, changed[2].mode = "different", "100644"
	changed[2].parents = []string{"git-b", "git-a"}
	want := []fictionalLoss{{"native-merge", "content"}, {"native-merge", "mode"}, {"native-merge", "parents"}}
	if got := compareFictionalManifest(native, changed, mapping); !reflect.DeepEqual(got, want) {
		t.Fatalf("losses %v, want %v", got, want)
	}
	unsupported := append([]fictionalChange(nil), native...)
	unsupported[0].unsupported = "fictional native-only metadata"
	if got := compareFictionalManifest(unsupported, good, mapping); !reflect.DeepEqual(got, []fictionalLoss{{"native-a", "unrepresentable"}}) {
		t.Fatal(got)
	}
	// Unrepresentable native metadata is still reported when mapping/export is missing.
	if got := compareFictionalManifest(unsupported[:1], nil, nil); !reflect.DeepEqual(got, []fictionalLoss{{"native-a", "unrepresentable"}, {"native-a", "missing-mapping"}}) {
		t.Fatal(got)
	}
	if got := compareFictionalManifest(native[:1], nil, nil); !reflect.DeepEqual(got, []fictionalLoss{{"native-a", "missing-mapping"}}) {
		t.Fatal(got)
	}
	if got := compareFictionalManifest(native[:1], nil, mapping[:1]); !reflect.DeepEqual(got, []fictionalLoss{{"native-a", "missing-export"}}) {
		t.Fatal(got)
	}
	if got := compareFictionalManifest(native[:1], good[:1], append(mapping[:1:1], mapping[0])); !reflect.DeepEqual(got, []fictionalLoss{{"native-a", "ambiguous-mapping"}}) {
		t.Fatal(got)
	}
	if got := compareFictionalManifest(native[:1], append(good[:1:1], good[0]), mapping[:1]); !reflect.DeepEqual(got, []fictionalLoss{{"native-a", "ambiguous-export"}}) {
		t.Fatal(got)
	}
	// Extra unexpected exports and orphan mappings are detected.
	if got := compareFictionalManifest(native[:1], good[:2], mapping[:1]); !reflect.DeepEqual(got, []fictionalLoss{{"git-b", "unexpected-export"}}) {
		t.Fatal(got)
	}
	if got := compareFictionalManifest(native[:1], good[:1], mapping[:2]); !reflect.DeepEqual(got, []fictionalLoss{{"native-b", "orphan-mapping"}}) {
		t.Fatal(got)
	}
	// Duplicate native IDs are rejected.
	dupNative := append([]fictionalChange(nil), native[:1]...)
	dupNative = append(dupNative, native[0])
	if got := compareFictionalManifest(dupNative, good[:1], mapping[:1]); !reflect.DeepEqual(got, []fictionalLoss{{"native-a", "duplicate-native"}, {"native-a", "duplicate-native"}}) {
		t.Fatal(got)
	}
	// Dangling parents (mapped, but missing from native/exported) fail parent parity.
	danglingNative := []fictionalChange{native[0], {id: "native-child", content: "c", mode: "100644", parents: []string{"native-ghost"}}}
	danglingMapping := []fictionalMapping{{"native-a", "git-a"}, {"native-child", "git-child"}, {"native-ghost", "git-ghost"}}
	danglingExport := []fictionalChange{good[0], {id: "git-child", content: "c", mode: "100644", parents: []string{"git-ghost"}}}
	if got := compareFictionalManifest(danglingNative, danglingExport, danglingMapping); !reflect.DeepEqual(got, []fictionalLoss{{"native-child", "parents"}, {"native-ghost", "orphan-mapping"}}) {
		t.Fatal(got)
	}
	// Empty IDs on either side are rejected even if mapped.
	if got := compareFictionalManifest([]fictionalChange{{id: ""}}, []fictionalChange{{id: ""}}, []fictionalMapping{{"", "git-x"}}); !reflect.DeepEqual(got, []fictionalLoss{{"", "invalid-id"}, {"", "orphan-mapping"}, {"", "unexpected-export"}}) {
		t.Fatal(got)
	}
}
