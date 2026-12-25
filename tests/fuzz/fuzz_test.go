//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	isWorker := false
	target := ""
	for _, arg := range os.Args[1:] {
		if arg == "-worker" {
			isWorker = true
		} else if strings.HasPrefix(arg, "-target=") {
			target = strings.TrimPrefix(arg, "-target=")
		}
	}
	if isWorker {
		switch os.Getenv("SCION_FUZZ_FAULT_MODE") {
		case "crash_marker":
			data, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
			if err != nil {
				os.Exit(1)
			}
			if bytes.Contains(data, []byte("CRASH")) {
				panic("synthetic crash marker triggered")
			}
			os.Exit(0)
		case "hang_deadline":
			data, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
			if err != nil {
				os.Exit(1)
			}
			if bytes.Contains(data, []byte("HANG")) {
				time.Sleep(5 * time.Second)
			}
			os.Exit(0)
		case "nonzero_exit":
			data, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
			if err != nil {
				os.Exit(1)
			}
			if bytes.Contains(data, []byte("EXHAUST")) {
				_, _ = os.Stderr.WriteString("simulated resource exhaustion failure\n")
				os.Exit(1)
			}
			os.Exit(0)
		default:
			if err := run(settings{worker: true, target: target}); err != nil {
				_, _ = os.Stderr.WriteString(err.Error() + "\n")
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func TestBoundedFuzzCampaigns(t *testing.T) {
	corpusDir := filepath.Join(t.TempDir(), "corpus")
	// Exercise full subprocess campaign across all targets with a bounded seed slice
	// so -race subprocess startup stays well under per-package CI timeouts.
	s := settings{
		target:     "all",
		corpus:     corpusDir,
		iterations: 1,
		seed:       60,
		timeout:    5 * time.Second,
	}
	if err := runCampaign(s, [][]byte{[]byte("a/b")}); err != nil {
		t.Fatalf("bounded subprocess campaign failed: %v", err)
	}
}

func TestInProcessDeterministicCampaigns(t *testing.T) {
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			seeds, err := seedInputs(target)
			if err != nil {
				t.Fatal(err)
			}
			for i, seed := range seeds {
				if err := check(target, seed); err != nil {
					t.Fatalf("seed %d failed: %v", i, err)
				}
			}
			rng := rand.New(rand.NewSource(60))
			for iter := 0; iter < 150; iter++ {
				mut := mutate(rng, seeds[rng.Intn(len(seeds))])
				if err := check(target, mut); err != nil {
					t.Fatalf("mutation %d failed: %v", iter, err)
				}
			}
		})
	}
}

type campaignRecord struct {
	Target       string `json:"target"`
	Seed         int64  `json:"seed"`
	Case         int    `json:"case"`
	Timeout      string `json:"timeout"`
	Original     string `json:"original"`
	Minimized    string `json:"minimized"`
	Failure      string `json:"failure"`
	FailureClass string `json:"failure_class"`
}

func readCampaignRecord(t *testing.T, corpusDir string) campaignRecord {
	t.Helper()
	entries, err := os.ReadDir(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	var jsonPath string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			jsonPath = filepath.Join(corpusDir, e.Name())
		}
	}
	if jsonPath == "" {
		t.Fatalf("no diagnostic json record written in %s", corpusDir)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec campaignRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestFailurePreservationAndMinimization(t *testing.T) {
	t.Run("crash_preserved_and_minimized", func(t *testing.T) {
		corpusDir := filepath.Join(t.TempDir(), "corpus")
		input := []byte("AA-CRASH")
		s := settings{
			target:     "paths",
			corpus:     corpusDir,
			iterations: 1,
			seed:       60,
			timeout:    5 * time.Second,
			workerEnv:  []string{"SCION_FUZZ_FAULT_MODE=crash_marker"},
		}
		err := runCampaign(s, [][]byte{input})
		if err == nil {
			t.Fatal("expected crashing campaign to return error")
		}
		rec := readCampaignRecord(t, corpusDir)
		if rec.Target != "paths" || !strings.HasPrefix(rec.FailureClass, "exit/2/") {
			t.Fatalf("unexpected failure record: %+v", rec)
		}
		origBytes, err := os.ReadFile(rec.Original)
		if err != nil || !bytes.Equal(origBytes, input) {
			t.Fatalf("original seed mismatch: err=%v len=%d", err, len(origBytes))
		}
		minBytes, err := os.ReadFile(rec.Minimized)
		if err != nil || len(minBytes) >= len(origBytes) || !bytes.Contains(minBytes, []byte("CRASH")) {
			t.Fatalf("minimized seed did not shrink properly: err=%v orig=%d min=%d (%q)", err, len(origBytes), len(minBytes), minBytes)
		}
		for _, artifact := range []string{rec.Original, rec.Minimized} {
			info, err := os.Stat(artifact)
			if err != nil || info.Mode() != 0600 {
				t.Fatalf("expected 0600 permissions on %s, got %v err=%v", artifact, info.Mode(), err)
			}
			replayErr := run(settings{
				target:    "paths",
				replay:    artifact,
				timeout:   5 * time.Second,
				workerEnv: s.workerEnv,
			})
			if replayErr == nil {
				t.Fatalf("expected replay of %s to reproduce failure", artifact)
			}
		}
	})

	t.Run("resource_exhaustion_deadline_is_failure", func(t *testing.T) {
		corpusDir := filepath.Join(t.TempDir(), "corpus")
		input := []byte("AA-HANG")
		s := settings{
			target:     "blob",
			corpus:     corpusDir,
			iterations: 1,
			seed:       60,
			timeout:    2 * time.Second,
			workerEnv:  []string{"SCION_FUZZ_FAULT_MODE=hang_deadline"},
		}
		err := runCampaign(s, [][]byte{input})
		if err == nil {
			t.Fatal("expected deadline exhaustion to fail rather than be skipped")
		}
		rec := readCampaignRecord(t, corpusDir)
		if rec.FailureClass != "resource/deadline" {
			t.Fatalf("expected resource/deadline failure class, got %+v", rec)
		}
		minBytes, err := os.ReadFile(rec.Minimized)
		if err != nil || !bytes.Contains(minBytes, []byte("HANG")) || len(minBytes) >= len(input) {
			t.Fatalf("minimized timeout seed invalid: err=%v min=%q", err, minBytes)
		}
	})

	t.Run("nonzero_exit_is_failure", func(t *testing.T) {
		corpusDir := filepath.Join(t.TempDir(), "corpus")
		input := []byte("EXHAUST")
		s := settings{
			target:     "transport",
			corpus:     corpusDir,
			iterations: 1,
			seed:       60,
			timeout:    5 * time.Second,
			workerEnv:  []string{"SCION_FUZZ_FAULT_MODE=nonzero_exit"},
		}
		err := runCampaign(s, [][]byte{input})
		if err == nil {
			t.Fatal("expected nonzero exit to fail")
		}
		rec := readCampaignRecord(t, corpusDir)
		if !strings.HasPrefix(rec.FailureClass, "exit/1/") {
			t.Fatalf("expected exit/1 failure class, got %+v", rec)
		}
	})
}

func TestCorpusAndReplaySecurity(t *testing.T) {
	base := t.TempDir()

	// Corpus directory with permissive permissions must be rejected.
	wideDir := filepath.Join(base, "wide")
	if err := os.Mkdir(wideDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wideDir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := openCorpus(wideDir); err == nil {
		t.Fatal("openCorpus accepted non-0700 directory")
	}

	// Corpus directory as symlink must be rejected.
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := openCorpus(linkDir); err == nil {
		t.Fatal("openCorpus followed symlink")
	}

	// Replay security checks.
	seedPath := filepath.Join(base, "seed.bin")
	if err := os.WriteFile(seedPath, []byte("a/b"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(seedPath, 0644); err != nil {
		t.Fatal(err)
	}
	if err := run(settings{target: "paths", replay: seedPath, timeout: time.Second, iterations: 1}); err == nil {
		t.Fatal("replay accepted non-0600 file")
	}
	if err := os.Chmod(seedPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(settings{target: "all", replay: seedPath, timeout: time.Second, iterations: 1}); err == nil {
		t.Fatal("replay accepted target=all")
	}
	if err := run(settings{target: "paths", replay: seedPath, timeout: 5 * time.Second, iterations: 1}); err != nil {
		t.Fatalf("valid replay failed: %v", err)
	}

	// Invalid campaign bounds must fail closed.
	for _, bad := range []settings{
		{target: "paths", corpus: realDir, iterations: 0, timeout: time.Second},
		{target: "paths", corpus: realDir, iterations: 1001, timeout: time.Second},
		{target: "paths", corpus: realDir, iterations: 1, timeout: 10 * time.Millisecond},
		{target: "paths", corpus: realDir, iterations: 1, timeout: 20 * time.Second},
		{target: "unknown", corpus: realDir, iterations: 1, timeout: time.Second},
		{target: "paths", corpus: "", iterations: 1, timeout: time.Second},
	} {
		if err := run(bad); err == nil {
			t.Fatalf("expected invalid campaign bounds error for %+v", bad)
		}
	}
}

func runBoundedFuzzCheck(t *testing.T, target string, data []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- check(target, data)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s invariant failure: %v", target, err)
		}
	case <-ctx.Done():
		t.Fatalf("%s resource exhaustion: deadline exceeded (%v)", target, ctx.Err())
	}
}

func seedFuzzTarget(f *testing.F, target string) {
	f.Helper()
	seeds, err := seedInputs(target)
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range seeds {
		f.Add(s)
	}
}

func FuzzPaths(f *testing.F) {
	seedFuzzTarget(f, "paths")
	f.Fuzz(func(t *testing.T, data []byte) {
		runBoundedFuzzCheck(t, "paths", data)
	})
}

func FuzzBlobAndEnvelopeCodecs(f *testing.F) {
	seedFuzzTarget(f, "blob")
	f.Fuzz(func(t *testing.T, data []byte) {
		runBoundedFuzzCheck(t, "blob", data)
	})
}

func FuzzChangesetCodecAndValidation(f *testing.F) {
	seedFuzzTarget(f, "changesets")
	f.Fuzz(func(t *testing.T, data []byte) {
		runBoundedFuzzCheck(t, "changesets", data)
	})
}

func FuzzTransportEnvelopesAndAdmission(f *testing.F) {
	seedFuzzTarget(f, "admission")
	seedFuzzTarget(f, "transport")
	f.Fuzz(func(t *testing.T, data []byte) {
		runBoundedFuzzCheck(t, "admission", data)
		runBoundedFuzzCheck(t, "transport", data)
	})
}
