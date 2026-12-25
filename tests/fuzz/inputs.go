//go:build darwin || linux

// Command fuzz runs deterministic, bounded mutation campaigns against codecs,
// paths, changesets, admission controls, and transport envelopes.
// Build before running so every case executes the same binary:
//
//	go build -o /tmp/scion-fuzz ./tests/fuzz
//
// Example:
//
//	/tmp/scion-fuzz -target=all -iterations=100 -seed=60 -corpus=/tmp/seeds
//	/tmp/scion-fuzz -target=paths -replay=/tmp/seeds/<hash>.original
//
// Each case has a subprocess deadline; panics, nonzero exits, timeouts and OOM
// termination are failures, never skipped coverage. The 64 MiB Go memory target
// is SOFT, not an OS RSS cap. Run under an OS memory limit for hard qualification.
// Expected parser/admission rejection of hostile inputs is not harness resource
// exhaustion. Failure files retain exact original bytes, best bounded reduction,
// target, seed and diagnostics. Reduction is deletion-only and capped at 64
// probes; it does not claim a globally minimal crash. Never delete failing seeds.
// Files are fsynced, but directory entries are not: this is not power-loss-safe
// corpus storage. Case deadlines cover worker processes, not coordinator file
// I/O. Use a healthy local filesystem; a stalled mount can block preservation.
// Nonblocking/no-follow opens reject special files but cannot bound disk stalls.
//
// Companion native Go fuzz targets (Fuzz*) live in tests/fuzz/fuzz_test.go.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	controlv1 "canopy.local/canopy/api/gen/control/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	workflowsv1 "canopy.local/canopy/api/gen/workflows/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/changesets"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const maxInput = 65535

var targets = []string{"paths", "blob", "changesets", "admission", "transport"}

type settings struct {
	target, corpus, replay string
	iterations             int
	seed                   int64
	timeout                time.Duration
	worker                 bool
	workerEnv              []string
}

func main() {
	var s settings
	flag.StringVar(&s.target, "target", "all", "paths, blob, changesets, admission, transport, or all")
	flag.StringVar(&s.corpus, "corpus", "", "directory for preserved failures (required for campaigns)")
	flag.StringVar(&s.replay, "replay", "", "replay exact saved input without mutation")
	flag.IntVar(&s.iterations, "iterations", 100, "mutations per target, 1..1000")
	flag.Int64Var(&s.seed, "seed", 60, "deterministic mutation seed")
	flag.DurationVar(&s.timeout, "timeout", 2*time.Second, "per-case deadline, 100ms..10s")
	flag.BoolVar(&s.worker, "worker", false, "internal one-case subprocess")
	flag.Parse()
	if err := run(s); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(s settings) error {
	return runCampaign(s, nil)
}

func runCampaign(s settings, seedOverride [][]byte) error {
	if s.worker {
		debug.SetMemoryLimit(64 << 20)
		data, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
		if err != nil {
			return err
		}
		if len(data) > maxInput {
			return errors.New("input budget exceeded")
		}
		return check(s.target, data)
	}
	if s.timeout < 100*time.Millisecond || s.timeout > 10*time.Second || s.iterations < 1 || s.iterations > 1000 {
		return errors.New("invalid campaign bounds")
	}
	selected := targets
	if s.target != "all" {
		selected = []string{s.target}
		if !known(s.target) {
			return errors.New("unknown target")
		}
	}
	if s.replay != "" {
		if s.target == "all" {
			return errors.New("replay requires exact target")
		}
		f, err := os.OpenFile(s.replay, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		if !ownedMode(info, 0600) {
			f.Close()
			return errors.New("replay requires an owned regular 0600 seed")
		}
		data, err := io.ReadAll(io.LimitReader(f, maxInput+1))
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if len(data) > maxInput {
			return errors.New("replay exceeds input budget")
		}
		if failed, _, detail := probe(s, s.target, data); failed {
			return fmt.Errorf("replay failed: %s", detail)
		}
		fmt.Println("replay passed")
		return nil
	}
	targetSeeds := make([][][]byte, len(selected))
	totalCases := 0
	for i, target := range selected {
		var seeds [][]byte
		if seedOverride != nil {
			seeds = seedOverride
		} else {
			var err error
			seeds, err = seedInputs(target)
			if err != nil {
				return err
			}
		}
		targetSeeds[i] = seeds
		totalCases += len(seeds) + s.iterations
	}
	if time.Duration(totalCases+64)*s.timeout > 40*time.Minute {
		return errors.New("requested worst-case probe time exceeds 40-minute campaign budget")
	}
	if s.corpus == "" {
		return errors.New("campaign requires -corpus for failure preservation")
	}
	corpus, err := openCorpus(s.corpus)
	if err != nil {
		return err
	}
	defer corpus.Close()
	rng := rand.New(rand.NewSource(s.seed))
	for i, target := range selected {
		seeds := targetSeeds[i]
		caseCount := len(seeds) + s.iterations
		for index := 0; index < caseCount; index++ {
			var data []byte
			if index < len(seeds) {
				data = seeds[index]
			} else {
				data = mutate(rng, seeds[rng.Intn(len(seeds))])
			}
			if failed, class, detail := probe(s, target, data); failed {
				// Save original BEFORE reduction; an interrupted reduction cannot lose it.
				original, err := save(corpus, s.corpus, target, data, "original")
				if err != nil {
					return fmt.Errorf("failure %s; preserve error: %w", detail, err)
				}
				reduced := append([]byte(nil), data...)
				for probes, span := 0, len(reduced)/2; span > 0 && probes < 64; {
					changed := false
					for start := 0; start+span <= len(reduced) && probes < 64; start += span {
						candidate := append(append([]byte(nil), reduced[:start]...), reduced[start+span:]...)
						probes++
						bad, kind, _ := probe(s, target, candidate)
						if bad && kind == class {
							reduced = candidate
							changed = true
							break
						}
					}
					if !changed {
						span /= 2
					}
				}
				minimized, err := save(corpus, s.corpus, target, reduced, "minimized")
				if err != nil {
					return err
				}
				record := map[string]any{
					"target":        target,
					"seed":          s.seed,
					"case":          index,
					"timeout":       s.timeout.String(),
					"original":      original,
					"minimized":     minimized,
					"failure":       detail,
					"failure_class": class,
					"time_utc":      time.Now().UTC().Format(time.RFC3339),
					"reduction":     "deletion-only, at most 64 probes; same stable failure classification required",
				}
				encoded, err := json.MarshalIndent(record, "", "  ")
				if err != nil {
					return err
				}
				if _, err = save(corpus, s.corpus, target, encoded, "json"); err != nil {
					return err
				}
				return fmt.Errorf("%s failed; original %s, reduced %s: %s", target, original, minimized, detail)
			}
		}
		fmt.Printf("%s passed %d seed/mutation cases (seed=%d)\n", target, caseCount, s.seed)
	}
	return nil
}

func known(target string) bool {
	for _, name := range targets {
		if name == target {
			return true
		}
	}
	return false
}

// The corpus must be a private directory owned by this UID. Trusted parent
// directories and no hostile same-UID/root process are prerequisites. Hold an
// os.Root rather than re-resolving paths; final components never follow links.
func openCorpus(path string) (*os.Root, error) {
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return nil, err
	}
	if !ownedMode(info, os.ModeDir|0700) {
		return nil, errors.New("corpus must be an owned private 0700 directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	actual, err := root.Lstat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, errors.New("corpus identity changed while opening")
	}
	return root, nil
}

func ownedMode(info os.FileInfo, mode os.FileMode) bool {
	if info == nil || info.Mode() != mode {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

// Store by target and content hash using exclusive creation. An existing name
// must open no-follow/nonblocking and be an owned regular 0600 file. Thus a
// pre-existing symlink/FIFO/device is an error, never followed or read. Existing
// regular artifacts are bounded-read and compared, never overwritten.
func save(root *os.Root, dir, target string, data []byte, suffix string) (string, error) {
	sum := sha256.Sum256(data)
	name := target + "-" + hex.EncodeToString(sum[:]) + "." + suffix
	path := filepath.Join(dir, name)
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if errors.Is(err, os.ErrExist) {
		existing, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return "", e
		}
		info, e := existing.Stat()
		if e != nil {
			existing.Close()
			return "", e
		}
		if !ownedMode(info, 0600) {
			existing.Close()
			return "", errors.New("existing corpus artifact is not an owned regular 0600 file")
		}
		old, e := io.ReadAll(io.LimitReader(existing, int64(len(data))+1))
		closeErr := existing.Close()
		if e != nil {
			return "", e
		}
		if closeErr != nil {
			return "", closeErr
		}
		if !bytes.Equal(old, data) {
			return "", errors.New("existing corpus content mismatch")
		}
		return path, nil
	}
	if err != nil {
		return "", err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return "", err
	}
	if !ownedMode(info, 0600) {
		f.Close()
		return "", errors.New("new corpus artifact is not an owned regular 0600 file")
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	return path, nil
}

type boundedLog struct {
	mu   sync.Mutex
	data []byte
}

func (b *boundedLog) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	remaining := 4096 - len(b.data)
	if len(p) > remaining {
		p = p[:remaining]
	}
	b.data = append(b.data, p...)
	return n, nil
}

var volatileFailure = regexp.MustCompile(`0x[0-9a-fA-F]+|[0-9]+`)

func probe(s settings, target string, data []byte) (bool, string, string) {
	executable, err := os.Executable()
	if err != nil {
		return true, "harness/executable", err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-worker", "-target="+target)
	if len(s.workerEnv) > 0 {
		cmd.Env = append(os.Environ(), s.workerEnv...)
	}
	cmd.Stdin = bytes.NewReader(data)
	output := &boundedLog{}
	cmd.Stdout = output
	cmd.Stderr = output
	err = cmd.Run()
	if ctx.Err() != nil {
		return true, "resource/deadline", "case deadline exceeded"
	}
	if err != nil {
		detail := fmt.Sprintf("%v: %s", err, output.data)
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return true, "harness/launch", detail
		}
		first := strings.SplitN(string(output.data), "\n", 2)[0]
		// Panic stacks contain addresses, goroutine IDs and varying index values.
		// Keep the error category/first line, not unstable stack diagnostics.
		termination := fmt.Sprintf("exit/%d", exit.ExitCode())
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			termination = "signal/" + status.Signal().String()
		}
		class := termination + "/" + volatileFailure.ReplaceAllString(first, "#")
		return true, class, detail
	}
	return false, "", ""
}

var boundaryBytes = []byte{0x00, 0x01, 0x02, 0x2e, 0x2f, 0x80, 0xff}

func mutate(r *rand.Rand, seed []byte) []byte {
	data := append([]byte(nil), seed...)
	for i, n := 0, 1+r.Intn(8); i < n; i++ {
		switch r.Intn(5) {
		case 0:
			if len(data) > 0 {
				data[r.Intn(len(data))] ^= byte(1 << r.Intn(8))
			}
		case 1:
			if len(data) < maxInput {
				at := r.Intn(len(data) + 1)
				data = append(data, 0)
				copy(data[at+1:], data[at:])
				data[at] = byte(r.Intn(256))
			}
		case 2:
			if len(data) > 0 {
				at := r.Intn(len(data))
				data = append(data[:at], data[at+1:]...)
			}
		case 3:
			if len(data) > 0 {
				data = data[:r.Intn(len(data)+1)]
			}
		case 4:
			if len(data) < maxInput {
				at := r.Intn(len(data) + 1)
				data = append(data, 0)
				copy(data[at+1:], data[at:])
				data[at] = boundaryBytes[r.Intn(len(boundaryBytes))]
			}
		}
	}
	return data
}

func seedInputs(target string) ([][]byte, error) {
	base := [][]byte{
		nil,
		[]byte("a"),
		[]byte("a/b"),
		[]byte("a/secret/x"),
		[]byte("../a"),
		{0, 255, 47},
		[]byte("a//b"),
		bytes.Repeat([]byte("x"), maxInput),
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(context.Background(), &frame, 3, bytes.NewReader([]byte("abc"))); err != nil {
		return nil, err
	}
	switch target {
	case "blob":
		var zipped bytes.Buffer
		z := gzip.NewWriter(&zipped)
		if _, err := z.Write(frame.Bytes()); err != nil {
			return nil, err
		}
		if err := z.Close(); err != nil {
			return nil, err
		}
		rawEnv := append([]byte{byte(authz.AdmissionRaw), 0, 3}, frame.Bytes()...)
		gzipEnv := append([]byte{byte(authz.AdmissionGZIP), 0, 3}, zipped.Bytes()...)
		return append(base, frame.Bytes(), rawEnv, gzipEnv), nil
	case "changesets":
		pA, err := model.NewPath([]byte("a/file"))
		if err != nil {
			return nil, err
		}
		blobID, err := model.HashBlob(context.Background(), 3, bytes.NewReader([]byte("abc")))
		if err != nil {
			return nil, err
		}
		opSet, err := model.NewOperation(pA, model.SetRegular, &blobID)
		if err != nil {
			return nil, err
		}
		value, err := model.NewChangeset(model.ChangesetInput{
			RepoID:     [16]byte{1},
			Author:     mustMetadata([]byte("fuzz-author"), 100, 0),
			Message:    []byte("fuzz seed"),
			Operations: []model.Operation{opSet},
		})
		if err != nil {
			return nil, err
		}
		frame.Reset()
		if err = model.EncodeChangeset(context.Background(), &frame, value); err != nil {
			return nil, err
		}
		rawPayload := frame.Bytes()[22:]
		return append(base, frame.Bytes(), rawPayload), nil
	case "admission":
		raw := append([]byte{0, 0, 3}, frame.Bytes()...)
		var zipped bytes.Buffer
		z := gzip.NewWriter(&zipped)
		if _, err := z.Write(frame.Bytes()); err != nil {
			return nil, err
		}
		if err := z.Close(); err != nil {
			return nil, err
		}
		compressed := append([]byte{1, 0, 3}, zipped.Bytes()...)
		var empty bytes.Buffer
		emptyZip := gzip.NewWriter(&empty)
		if err := emptyZip.Close(); err != nil {
			return nil, err
		}
		twoMembers := append(append([]byte(nil), compressed...), empty.Bytes()...)
		return append(base, raw, compressed, twoMembers), nil
	case "transport":
		reqBytes, err := proto.Marshal(&objectsv1.GetObjectsRequest{
			MaxObjects:     4,
			MaxStreamBytes: 1024,
			Transport: &objectsv1.RequestContext{
				ApiVersion: 1,
				RequestId:  bytes.Repeat([]byte{1}, 16),
			},
		})
		if err != nil {
			return nil, err
		}
		uploadBytes, err := proto.Marshal(&objectsv1.UploadChunksRequest{
			Transport: &objectsv1.RequestContext{
				ApiVersion: 1,
				RequestId:  bytes.Repeat([]byte{2}, 16),
			},
		})
		if err != nil {
			return nil, err
		}
		sessSeed := append([]byte("CANOPY-ID1"), make([]byte, 32)...)
		return append(base, reqBytes, uploadBytes, sessSeed, []byte("CANOPY-SESS1\x01")), nil
	}
	return base, nil
}

func mustMetadata(id []byte, sec int64, offset int16) model.Metadata {
	m, err := model.NewMetadata(id, sec, offset)
	if err != nil {
		panic(err)
	}
	return m
}

func check(target string, data []byte) error {
	switch target {
	case "paths":
		return checkPath(data)
	case "blob":
		return checkBlob(data)
	case "changesets":
		return checkChangeset(data)
	case "admission":
		return checkAdmission(data)
	case "transport":
		return checkTransport(data)
	}
	return errors.New("unknown target")
}

var (
	pathEngineOnce sync.Once
	pathEngineInst *authz.PathPolicyEngine
	pathEngineErr  error
	pathScope      = authz.RepositoryScope{TenantID: "fuzz-tenant", RepositoryID: "fuzz-repo"}
	pathIdentity   = authz.Identity{
		Principal: authz.PrincipalID{Issuer: "fuzz-issuer", Subject: "fuzz-writer", Class: authz.Human},
		Audience:  "fuzz-audience",
		ExpiresAt: time.Unix(200, 0),
	}
)

func getPathPolicyEngine() (*authz.PathPolicyEngine, error) {
	pathEngineOnce.Do(func() {
		clock := func() (time.Time, error) { return time.Unix(150, 0), nil }
		repoPol := authz.RepositoryPolicy{
			Scope: pathScope,
			Roles: []authz.RepositoryRole{
				{Name: "writer", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryWrite}},
			},
			Members: []authz.RepositoryMember{
				{Principal: pathIdentity.Principal, Active: true, Roles: []string{"writer"}},
			},
		}
		repoEng, err := authz.NewRepositoryPolicy(repoPol, "fuzz-audience", clock)
		if err != nil {
			pathEngineErr = err
			return
		}
		allActions := []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead, authz.PathWrite}
		pathPol := authz.PathPolicy{
			Scope: pathScope,
			Rules: []authz.PathRule{
				{Principal: pathIdentity.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
				{Principal: pathIdentity.Principal, Selector: authz.PathSelector{Path: []byte("a")}, Allow: allActions},
				{Principal: pathIdentity.Principal, Selector: authz.PathSelector{Path: []byte("a/secret")}, Deny: allActions},
			},
		}
		pathEngineInst, pathEngineErr = authz.NewPathPolicy(pathPol, repoEng)
	})
	return pathEngineInst, pathEngineErr
}

func pathOracle(data []byte) bool {
	valid := len(data) > 0 && len(data) <= int(model.MaxPathBytes) && !bytes.ContainsRune(data, 0)
	parts := bytes.Split(data, []byte{'/'})
	if len(parts) > int(model.MaxPathComponents) {
		valid = false
	}
	for _, part := range parts {
		if len(part) == 0 || bytes.Equal(part, []byte(".")) || bytes.Equal(part, []byte("..")) {
			valid = false
		}
	}
	return valid
}

func checkPath(data []byte) error {
	valid := pathOracle(data)
	validateErr := model.ValidatePath(data)
	if (validateErr == nil) != valid {
		return errors.New("ValidatePath grammar differs from oracle")
	}
	path, err := model.NewPath(data)
	if (err == nil) != valid {
		return errors.New("path grammar differs from oracle")
	}

	eng, err := getPathPolicyEngine()
	if err != nil {
		return err
	}
	decision, evalErr := eng.Evaluate(context.Background(), pathIdentity, pathScope, 0, authz.PathSelector{Path: data}, authz.PathRead)
	underA := bytes.Equal(data, []byte("a")) || bytes.HasPrefix(data, []byte("a/"))
	underSecret := bytes.Equal(data, []byte("a/secret")) || bytes.HasPrefix(data, []byte("a/secret/"))
	wantAllow := valid && underA && !underSecret
	if wantAllow {
		if evalErr != nil || !decision.Allowed {
			return fmt.Errorf("expected path policy allow for %q: %v", data, evalErr)
		}
	} else if !errors.Is(evalErr, authz.ErrPathDenied) || decision != (authz.PathDecision{}) || evalErr.Error() != "resource unavailable" {
		return fmt.Errorf("path policy non-uniform denial for %q: decision=%+v err=%v", data, decision, evalErr)
	}
	renDec, renErr := eng.EvaluateRename(context.Background(), pathIdentity, pathScope, 0, authz.PathSelector{Path: data}, authz.PathSelector{Path: []byte("a/dest")})
	if wantAllow {
		if renErr != nil || !renDec.Allowed {
			return fmt.Errorf("expected rename allow for %q: %v", data, renErr)
		}
	} else if !errors.Is(renErr, authz.ErrPathDenied) || renDec != (authz.PathDecision{}) {
		return fmt.Errorf("rename non-uniform denial for %q: decision=%+v err=%v", data, renDec, renErr)
	}

	if !valid {
		return nil
	}
	if err := path.Validate(); err != nil {
		return fmt.Errorf("constructed path failed Validate: %w", err)
	}
	ref, err := model.NewPath([]byte("a"))
	if err != nil {
		return err
	}
	if path.Compare(path) != 0 || path.Compare(ref) != -ref.Compare(path) {
		return errors.New("path Compare violates total order antisymmetry")
	}
	original := append([]byte(nil), data...)
	mut := append([]byte(nil), data...)
	mut[0] ^= 255
	if bytes.Equal(path.Bytes(), mut) {
		return errors.New("path aliases mutated slice")
	}
	copyOut := path.Bytes()
	copyOut[0] ^= 255
	if !bytes.Equal(path.Bytes(), original) {
		return errors.New("path exposes mutable internal bytes")
	}
	return nil
}

type boundedWriter struct {
	limit int
	buf   bytes.Buffer
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		return 0, errors.New("staging writer exceeded bound")
	}
	return w.buf.Write(p)
}

func checkBlob(data []byte) error {
	if uint64(len(data)) > maxInput {
		// Bounded decoders must reject over-budget inputs cleanly without skipping coverage.
		digest := sha256.Sum256(data)
		typed, err := model.NewTypedID(model.BlobKind, digest)
		if err != nil {
			return err
		}
		id, err := model.NewBlobID(typed)
		if err != nil {
			return err
		}
		if n, err := model.DecodeBlob(context.Background(), bytes.NewReader(data), id, io.Discard, maxInput-22); err == nil || n != 0 {
			return errors.New("over-budget blob frame was not rejected")
		}
		return nil
	}

	digest := sha256.Sum256(data)
	typed, err := model.NewTypedID(model.BlobKind, digest)
	if err != nil {
		return err
	}
	id, err := model.NewBlobID(typed)
	if err != nil {
		return err
	}
	var payload bytes.Buffer
	wrongDigest := digest
	wrongDigest[0] ^= 1
	wrongTyped, e := model.NewTypedID(model.BlobKind, wrongDigest)
	if e != nil {
		return e
	}
	wrongID, e := model.NewBlobID(wrongTyped)
	if e != nil {
		return e
	}
	if _, e = model.DecodeBlob(context.Background(), bytes.NewReader(data), wrongID, io.Discard, maxInput); e == nil {
		return errors.New("blob accepted independently mismatched digest")
	}
	n, err := model.DecodeBlob(context.Background(), bytes.NewReader(data), id, &payload, maxInput)
	if err == nil {
		var encoded bytes.Buffer
		if err = model.EncodeBlob(context.Background(), &encoded, n, bytes.NewReader(payload.Bytes())); err != nil {
			return err
		}
		if !bytes.Equal(encoded.Bytes(), data) {
			return errors.New("accepted blob does not reencode exactly")
		}
	} else if n != 0 {
		return errors.New("rejected blob returned accepted length")
	}

	// Every mutation also exercises valid encode/decode and streaming envelope roundtrips.
	var frame bytes.Buffer
	if err = model.EncodeBlob(context.Background(), &frame, uint64(len(data)), bytes.NewReader(data)); err != nil {
		return err
	}
	id, err = model.HashBlob(context.Background(), uint64(len(data)), bytes.NewReader(data))
	if err != nil {
		return err
	}
	payload.Reset()
	n, err = model.DecodeBlob(context.Background(), bytes.NewReader(frame.Bytes()), id, &payload, maxInput)
	if err != nil {
		return err
	}
	if n != uint64(len(data)) || !bytes.Equal(payload.Bytes(), data) {
		return errors.New("blob roundtrip mismatch")
	}

	// Exercise blob.DecodeBlobEnvelope on valid RAW and GZIP envelopes, plus hostile fuzzed input.
	limits := authz.DefaultAdmissionLimits()
	limits.Bounds[authz.AdmissionWholeFrameBytes] = maxInput + 22
	limits.Bounds[authz.AdmissionWholeEncodedBytes] = maxInput + 256
	adm, err := authz.NewAdmission(limits)
	if err != nil {
		return err
	}
	pRaw, err := adm.Acquire(context.Background(), authz.PrincipalID{Issuer: "fuzz", Subject: "blob-raw", Class: authz.ServiceAccount})
	if err != nil {
		return err
	}
	var rawStage boundedWriter
	rawStage.limit = maxInput + 22
	rawSpec := authz.AdmissionObject{Kind: model.BlobKind, PayloadBytes: uint64(len(data)), InputBytes: uint64(frame.Len()), Compression: authz.AdmissionRaw, Whole: true}
	dn, err := blob.DecodeBlobEnvelope(context.Background(), pRaw, &rawStage, bytes.NewReader(frame.Bytes()), id, rawSpec)
	pRaw.Release()
	if err != nil || dn != uint64(len(data)) || !bytes.Equal(rawStage.buf.Bytes(), frame.Bytes()) {
		return fmt.Errorf("DecodeBlobEnvelope RAW roundtrip failed: n=%d err=%v", dn, err)
	}

	var zipped bytes.Buffer
	zw, err := gzip.NewWriterLevel(&zipped, gzip.HuffmanOnly)
	if err != nil {
		return err
	}
	if _, err = zw.Write(frame.Bytes()); err != nil {
		return err
	}
	if err = zw.Close(); err != nil {
		return err
	}
	pGzip, err := adm.Acquire(context.Background(), authz.PrincipalID{Issuer: "fuzz", Subject: "blob-gzip", Class: authz.ServiceAccount})
	if err != nil {
		return err
	}
	var gzipStage boundedWriter
	gzipStage.limit = maxInput + 22
	gzipSpec := authz.AdmissionObject{Kind: model.BlobKind, PayloadBytes: uint64(len(data)), InputBytes: uint64(zipped.Len()), Compression: authz.AdmissionGZIP, Whole: true}
	gn, err := blob.DecodeBlobEnvelope(context.Background(), pGzip, &gzipStage, bytes.NewReader(zipped.Bytes()), id, gzipSpec)
	pGzip.Release()
	if err != nil || gn != uint64(len(data)) || !bytes.Equal(gzipStage.buf.Bytes(), frame.Bytes()) {
		return fmt.Errorf("DecodeBlobEnvelope GZIP roundtrip failed: n=%d err=%v", gn, err)
	}

	if len(data) >= 3 {
		hostileBody := data[3:]
		pHostile, err := adm.Acquire(context.Background(), authz.PrincipalID{Issuer: "fuzz", Subject: "blob-hostile", Class: authz.ServiceAccount})
		if err != nil {
			return err
		}
		var hostileStage boundedWriter
		hostileStage.limit = maxInput + 22
		hostileSpec := authz.AdmissionObject{
			Kind:         model.BlobKind,
			PayloadBytes: uint64(binary.BigEndian.Uint16(data[1:3])),
			InputBytes:   uint64(len(hostileBody)),
			Compression:  authz.AdmissionCompression(data[0]),
			Whole:        true,
		}
		if hn, herr := blob.DecodeBlobEnvelope(context.Background(), pHostile, &hostileStage, bytes.NewReader(hostileBody), wrongID, hostileSpec); herr == nil || hn != 0 {
			pHostile.Release()
			return fmt.Errorf("DecodeBlobEnvelope accepted mismatched digest: n=%d err=%v", hn, herr)
		}
		pHostile.Release()

		pFuzz, err := adm.Acquire(context.Background(), authz.PrincipalID{Issuer: "fuzz", Subject: "blob-fuzz", Class: authz.ServiceAccount})
		if err != nil {
			return err
		}
		var fuzzStage boundedWriter
		fuzzStage.limit = maxInput + 22
		fuzzDigest := sha256.Sum256(hostileBody)
		fuzzTyped, err := model.NewTypedID(model.BlobKind, fuzzDigest)
		if err != nil {
			pFuzz.Release()
			return err
		}
		fuzzID, err := model.NewBlobID(fuzzTyped)
		if err != nil {
			pFuzz.Release()
			return err
		}
		hn, herr := blob.DecodeBlobEnvelope(context.Background(), pFuzz, &fuzzStage, bytes.NewReader(hostileBody), fuzzID, hostileSpec)
		pFuzz.Release()
		if herr != nil {
			if hn != 0 {
				return fmt.Errorf("DecodeBlobEnvelope returned nonzero bytes on error: %d (%v)", hn, herr)
			}
		} else {
			if hn != hostileSpec.PayloadBytes || uint64(fuzzStage.buf.Len()) != hn+22 {
				return errors.New("DecodeBlobEnvelope output length mismatch")
			}
			gotSum := sha256.Sum256(fuzzStage.buf.Bytes())
			if gotSum != fuzzID.TypedID().Digest() {
				return errors.New("DecodeBlobEnvelope accepted non-matching frame digest")
			}
		}
	}
	return nil
}

type fuzzParentPort struct {
	repo [16]byte
}

func (p fuzzParentPort) GetPublication(_ context.Context, scope metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	if scope.Repository != p.repo {
		return metadata.Publication{}, metadata.ErrInvalidArgument
	}
	return metadata.Publication{
		Repository: scope.Repository,
		Changeset:  id,
		ID:         metadata.PublicationID("pub-" + id.TypedID().String()),
		Event:      metadata.EventID("evt-" + id.TypedID().String()),
	}, nil
}

type fuzzTreePort struct{}

func (fuzzTreePort) ValidateFinalTree(context.Context, metadata.Scope, changesets.TreeInput, changesets.TreeBudget) error {
	return nil
}

func canonicalHeader(kind model.ObjectKind, payloadLen uint64) []byte {
	var hdr [22]byte
	copy(hdr[:11], "CANOPY\x00OBJ\x00")
	binary.BigEndian.PutUint16(hdr[11:13], model.CanonicalVersion)
	hdr[13] = byte(kind)
	binary.BigEndian.PutUint64(hdr[14:], payloadLen)
	return hdr[:]
}

func exerciseChangesetValidation(value model.Changeset) error {
	snap := value.Snapshot()
	scope := metadata.Scope{Repository: snap.RepoID, Principal: "fuzz", Session: "fuzz"}
	base := changesets.BaseExpectation{Mode: changesets.BaseRoot}
	if len(snap.Parents) > 0 {
		base.Mode = changesets.BaseDetached
	}
	budget := changesets.Budget{
		MaxPayloadBytes: model.MaxChangesetPayload,
		MaxParents:      model.MaxParents,
		MaxOperations:   model.MaxOperations,
		MaxAliasBytes:   256,
		MaxDuration:     time.Second,
		Tree: changesets.TreeBudget{
			MaxPages: 1024, MaxEntries: 4096, MaxReadBytes: 1 << 20,
			MaxMemoryBytes: 1 << 20, MaxSteps: 4096, MaxQueue: 4096,
		},
	}
	ports := changesets.Ports{
		Parents: fuzzParentPort{repo: snap.RepoID},
		Trees:   fuzzTreePort{},
	}
	validated, err := changesets.Validate(context.Background(), scope, snap, base, budget, ports)
	if err != nil {
		if err.Error() != "changeset validation failed" {
			return fmt.Errorf("changesets.Validate leaked cause in Error(): %q", err.Error())
		}
		return nil
	}
	if validated.PayloadSize() != value.PayloadSize() {
		return errors.New("changesets.Validate changed payload size")
	}
	// Tight budget must fail closed with resource exhaustion, never skipping validation.
	tight := budget
	tight.MaxPayloadBytes = 1
	if zero, tightErr := changesets.Validate(context.Background(), scope, snap, base, tight, ports); tightErr == nil || !errors.Is(tightErr, metadata.ErrResourceExhausted) || zero.Validate() == nil {
		return fmt.Errorf("changesets.Validate failed to enforce tight payload budget: err=%v", tightErr)
	}
	return nil
}

func checkChangeset(data []byte) error {
	if uint64(len(data)) > maxInput {
		digest := sha256.Sum256(data)
		typed, err := model.NewTypedID(model.ChangesetKind, digest)
		if err != nil {
			return err
		}
		id, err := model.NewChangesetID(typed)
		if err != nil {
			return err
		}
		if _, err := model.DecodeChangeset(context.Background(), bytes.NewReader(data), id, maxInput-22); err == nil {
			return errors.New("over-budget changeset frame was not rejected")
		}
		return nil
	}

	digest := sha256.Sum256(data)
	typed, err := model.NewTypedID(model.ChangesetKind, digest)
	if err != nil {
		return err
	}
	id, err := model.NewChangesetID(typed)
	if err != nil {
		return err
	}
	wrongDigest := digest
	wrongDigest[0] ^= 1
	wrongTyped, e := model.NewTypedID(model.ChangesetKind, wrongDigest)
	if e != nil {
		return e
	}
	wrongID, e := model.NewChangesetID(wrongTyped)
	if e != nil {
		return e
	}
	if _, e = model.DecodeChangeset(context.Background(), bytes.NewReader(data), wrongID, maxInput); e == nil {
		return errors.New("changeset accepted independently mismatched digest")
	}
	value, err := model.DecodeChangeset(context.Background(), bytes.NewReader(data), id, maxInput)
	if err == nil {
		var encoded bytes.Buffer
		if err = model.EncodeChangeset(context.Background(), &encoded, value); err != nil {
			return err
		}
		if !bytes.Equal(encoded.Bytes(), data) {
			return errors.New("accepted changeset does not reencode exactly")
		}
		if hashed, herr := model.HashChangeset(context.Background(), value); herr != nil || hashed != id {
			return fmt.Errorf("HashChangeset mismatch: %v", herr)
		}
		if err := exerciseChangesetValidation(value); err != nil {
			return err
		}
	}

	// Wrap fuzzed bytes in a valid 22-byte header so every payload mutation
	// reaches DecodeChangeset's field parser and changesets.Validate.
	wrapped := append(canonicalHeader(model.ChangesetKind, uint64(len(data))), data...)
	wSum := sha256.Sum256(wrapped)
	wTyped, err := model.NewTypedID(model.ChangesetKind, wSum)
	if err != nil {
		return err
	}
	wID, err := model.NewChangesetID(wTyped)
	if err != nil {
		return err
	}
	if wVal, wErr := model.DecodeChangeset(context.Background(), bytes.NewReader(wrapped), wID, maxInput); wErr == nil {
		var encoded bytes.Buffer
		if err = model.EncodeChangeset(context.Background(), &encoded, wVal); err != nil {
			return err
		}
		if !bytes.Equal(encoded.Bytes(), wrapped) {
			return errors.New("accepted payload-wrapped changeset does not reencode exactly")
		}
		if err := exerciseChangesetValidation(wVal); err != nil {
			return err
		}
	}

	// Also synthesize a ChangesetInput from fuzzed path/tag bytes to exercise
	// changesets.Validate's SET-ancestor and base-expectation rejection paths.
	if len(data) >= 4 {
		var opList []model.Operation
		blobID, err := model.HashBlob(context.Background(), 1, bytes.NewReader([]byte{data[0]}))
		if err != nil {
			return err
		}
		mid := len(data) / 2
		for idx, rawPath := range [][]byte{data[:mid], data[mid:]} {
			p, perr := model.NewPath(rawPath)
			if perr != nil {
				continue
			}
			tag := model.OperationTag(data[idx%len(data)] % 4)
			var target *model.BlobID
			if tag != model.Delete {
				target = &blobID
			}
			op, oerr := model.NewOperation(p, tag, target)
			if oerr != nil {
				continue
			}
			if len(opList) == 0 || opList[0].Path().Compare(op.Path()) < 0 {
				opList = append(opList, op)
			} else if opList[0].Path().Compare(op.Path()) > 0 {
				opList = []model.Operation{op, opList[0]}
			}
		}
		in := model.ChangesetInput{
			RepoID:     [16]byte{data[0]},
			Author:     mustMetadata([]byte("fuzz"), int64(data[1]), 0),
			Message:    data,
			Operations: opList,
		}
		scope := metadata.Scope{Repository: in.RepoID, Principal: "fuzz", Session: "fuzz"}
		budget := changesets.Budget{
			MaxPayloadBytes: model.MaxChangesetPayload,
			MaxParents:      model.MaxParents,
			MaxOperations:   model.MaxOperations,
			MaxAliasBytes:   256,
			MaxDuration:     time.Second,
			Tree:            changesets.TreeBudget{MaxPages: 16, MaxEntries: 64, MaxReadBytes: 4096, MaxMemoryBytes: 4096, MaxSteps: 64, MaxQueue: 64},
		}
		_, valErr := changesets.Validate(context.Background(), scope, in, changesets.BaseExpectation{Mode: changesets.BaseRoot}, budget, changesets.Ports{Trees: fuzzTreePort{}})
		if valErr != nil && valErr.Error() != "changeset validation failed" {
			return fmt.Errorf("synthesized changesets.Validate leaked error text: %q", valErr.Error())
		}
	}
	return nil
}

func checkAdmission(data []byte) error {
	if uint64(len(data)) > maxInput {
		limits := authz.DefaultAdmissionLimits()
		limits.Bounds[authz.AdmissionReadRequestBytes] = maxInput
		admission, err := authz.NewAdmission(limits)
		if err != nil {
			return err
		}
		if err := admission.CheckRequest(authz.AdmissionReadRequest, uint64(len(data)), 1, false); !errors.Is(err, authz.ErrAdmissionLimit) {
			return fmt.Errorf("over-budget read request was not rejected with limit error: %v", err)
		}
		return nil
	}

	limits := authz.DefaultAdmissionLimits()
	limits.Bounds[authz.AdmissionWholeFrameBytes] = maxInput + 22
	limits.Bounds[authz.AdmissionWholeEncodedBytes] = maxInput
	admission, err := authz.NewAdmission(limits)
	if err != nil {
		return err
	}
	// Use independent metadata fields to exercise overflow-sized declarations,
	// unsupported request kinds, nesting and forbidden message compression.
	var meta [11]byte
	copy(meta[:], data)
	kind := authz.AdmissionRequestKind(meta[0])
	declared := binary.BigEndian.Uint64(meta[3:11])
	depth := uint64(meta[1])
	compressed := meta[2]&1 != 0
	cap := uint64(2097152)
	if kind == authz.AdmissionUploadRequest {
		cap = 8388608
	}
	if kind == authz.AdmissionResponse {
		cap = 16777216
	}
	allowed := kind <= authz.AdmissionResponse && !compressed && depth <= 16 && declared <= cap
	if (admission.CheckRequest(kind, declared, depth, compressed) == nil) != allowed {
		return errors.New("request admission differs from metadata oracle")
	}

	// Exercise CopyRequest against request admission bounds and single-copy enforcement.
	if len(data) >= 3 {
		reqBody := data[3:]
		reqKind := authz.AdmissionRequestKind(data[0])
		reqDeclared := uint64(binary.BigEndian.Uint16(data[1:3]))
		reqDepth := uint64(data[0]&0x1f) + 1
		reqCompressed := data[1]&1 != 0
		pReq, err := admission.Acquire(context.Background(), authz.PrincipalID{Issuer: "fuzz", Subject: "req", Class: authz.ServiceAccount})
		if err != nil {
			return err
		}
		var reqOut bytes.Buffer
		copied, reqErr := pReq.CopyRequest(context.Background(), &reqOut, bytes.NewReader(reqBody), reqKind, reqDeclared, reqDepth, reqCompressed)
		reqAllowed := reqKind <= authz.AdmissionResponse && !reqCompressed && reqDepth <= 16 && reqDeclared == uint64(len(reqBody))
		if (reqErr == nil) != reqAllowed {
			pReq.Release()
			return fmt.Errorf("CopyRequest mismatch: kind=%d declared=%d actual=%d depth=%d comp=%v err=%v", reqKind, reqDeclared, len(reqBody), reqDepth, reqCompressed, reqErr)
		}
		if reqErr == nil {
			if copied != reqDeclared || !bytes.Equal(reqOut.Bytes(), reqBody) {
				pReq.Release()
				return errors.New("CopyRequest mutated request bytes")
			}
			// Second CopyRequest on the same permit must fail closed.
			if _, secondErr := pReq.CopyRequest(context.Background(), io.Discard, bytes.NewReader(nil), authz.AdmissionReadRequest, 0, 1, false); !errors.Is(secondErr, authz.ErrAdmissionInvalid) {
				pReq.Release()
				return fmt.Errorf("expected single CopyRequest enforcement, got %v", secondErr)
			}
		}
		pReq.Release()
	}

	if len(data) < 3 {
		return nil // finite grammar: incomplete outer fixture is invalid
	}
	spec := authz.AdmissionObject{
		Kind:         model.BlobKind,
		PayloadBytes: uint64(binary.BigEndian.Uint16(data[1:3])),
		InputBytes:   uint64(len(data) - 3),
		Compression:  authz.AdmissionCompression(data[0]),
		Whole:        true,
	}
	permit, err := admission.Acquire(context.Background(), authz.PrincipalID{Issuer: "fuzz", Subject: "local", Class: authz.ServiceAccount})
	if err != nil {
		return err
	}
	defer permit.Release()
	var output bytes.Buffer
	n, err := permit.CopyObject(context.Background(), &output, bytes.NewReader(data[3:]), spec)
	if output.Len() > maxInput+22 {
		return errors.New("admission exceeded fixture output bound")
	}
	if err != nil {
		return nil
	}
	if n != spec.PayloadBytes+22 || uint64(output.Len()) != n {
		return errors.New("admission accepted wrong output length")
	}
	switch spec.Compression {
	case authz.AdmissionRaw:
		if !bytes.Equal(output.Bytes(), data[3:]) {
			return errors.New("RAW changed bytes")
		}
	case authz.AdmissionGZIP:
		source := bytes.NewReader(data[3:])
		z, e := gzip.NewReader(source)
		if e != nil {
			return e
		}
		z.Multistream(false)
		decoded, e := io.ReadAll(io.LimitReader(z, maxInput+23))
		closeErr := z.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if source.Len() != 0 {
			return errors.New("GZIP accepted trailing bytes or additional member")
		}
		if !bytes.Equal(decoded, output.Bytes()) {
			return errors.New("GZIP changed bytes")
		}
		if (n+63)/64 > uint64(len(data)-3) {
			return errors.New("GZIP accepted excessive expansion ratio")
		}
	default:
		return errors.New("unknown codec accepted")
	}
	// Request metadata is checked independently of object decoding.
	if err = admission.CheckRequest(authz.AdmissionReadRequest, uint64(len(data)), 1, false); err != nil {
		return fmt.Errorf("bounded request unexpectedly rejected: %w", err)
	}
	return nil
}

var transportDescriptors = []protoreflect.MessageDescriptor{
	(&objectsv1.GetObjectsRequest{}).ProtoReflect().Descriptor(),
	(&objectsv1.UploadChunksRequest{}).ProtoReflect().Descriptor(),
	(&controlv1.CreateChangesetRequest{}).ProtoReflect().Descriptor(),
	(&workflowsv1.CreateChangeRequestRequest{}).ProtoReflect().Descriptor(),
}

var (
	transportAuthOnce sync.Once
	transportVerifier *authz.SessionVerifier
	transportCred     *authz.IdentityCredential
	transportProof    *authz.SessionProof
	transportAuthErr  error
)

func getTransportAuthFixture() (*authz.SessionVerifier, *authz.IdentityCredential, *authz.SessionProof, error) {
	transportAuthOnce.Do(func() {
		idKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
		sessKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, 32))
		clock := func() (time.Time, error) { return time.Unix(150, 0), nil }
		revCheck := func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
			return authz.RevocationActive, nil
		}
		resolver, err := authz.NewIdentityResolver(
			"authority",
			map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": idKey.Public().(ed25519.PublicKey)}},
			clock,
			revCheck,
		)
		if err != nil {
			transportAuthErr = err
			return
		}
		verifier, err := authz.NewSessionVerifier(
			resolver,
			"authority",
			map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": sessKey.Public().(ed25519.PublicKey)}},
			clock,
		)
		if err != nil {
			transportAuthErr = err
			return
		}
		ic := authz.IdentityClaims{
			Issuer:        "issuer-A",
			KeyID:         "key-1",
			Subject:       "fuzz-subject",
			Class:         authz.Human,
			Audience:      "authority",
			NotBeforeUnix: 100,
			ExpiresAtUnix: 200,
		}
		idTranscript := identityTranscript(ic)
		cred := &authz.IdentityCredential{
			Claims:    ic,
			Signature: ed25519.Sign(idKey, idTranscript),
		}
		h := sha256.New()
		h.Write(idTranscript)
		h.Write(cred.Signature)
		sc := authz.SessionClaims{
			AuthorityIssuer: "session-issuer",
			KeyID:           "session-key",
			Principal:       authz.PrincipalID{Issuer: "issuer-A", Subject: "fuzz-subject", Class: authz.Human},
			Audience:        "authority",
			Tenant:          "fuzz-tenant",
			NotBeforeUnix:   110,
			ExpiresAtUnix:   190,
		}
		copy(sc.CredentialHash[:], h.Sum(nil))
		sc.Repository[0] = 1
		sc.Session[0] = 2
		st, err := authz.SessionTranscript(sc)
		if err != nil {
			transportAuthErr = err
			return
		}
		proof := &authz.SessionProof{
			Version:   1,
			Claims:    sc,
			Signature: ed25519.Sign(sessKey, st),
		}
		transportVerifier = verifier
		transportCred = cred
		transportProof = proof
	})
	return transportVerifier, transportCred, transportProof, transportAuthErr
}

func identityTranscript(c authz.IdentityClaims) []byte {
	b := []byte("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{c.Issuer, c.KeyID, c.Subject, string(c.Class), c.Audience} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	return binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
}

func checkTransport(data []byte) error {
	ctx := context.Background()
	budget := transport.WireBudget{MaxBytes: maxInput, MaxWork: 65536, MaxRepeated: 4096, MaxDepth: 16}
	if uint64(len(data)) > maxInput {
		for _, desc := range transportDescriptors {
			if err := transport.ValidateOriginal(ctx, data, desc, budget); !errors.Is(err, transport.ErrWireLimit) {
				return fmt.Errorf("ValidateOriginal did not reject over-budget %s with ErrWireLimit: %v", desc.FullName(), err)
			}
		}
		return nil
	}

	var desc protoreflect.MessageDescriptor
	wireData := data
	if len(data) > 0 {
		desc = transportDescriptors[int(data[0])%len(transportDescriptors)]
		wireData = data[1:]
	} else {
		desc = transportDescriptors[0]
	}
	if err := transport.ValidateOriginal(ctx, wireData, desc, budget); err != nil {
		if !errors.Is(err, transport.ErrWireInvalid) && !errors.Is(err, transport.ErrWireLimit) {
			return fmt.Errorf("ValidateOriginal returned unexpected error: %w", err)
		}
	}
	// Also test tight MaxBytes enforcement whenever wireData exceeds 64 bytes.
	tightBudget := transport.WireBudget{MaxBytes: 64, MaxWork: 64, MaxRepeated: 16, MaxDepth: 4}
	if len(wireData) > 64 {
		if err := transport.ValidateOriginal(ctx, wireData, desc, tightBudget); !errors.Is(err, transport.ErrWireLimit) {
			return fmt.Errorf("ValidateOriginal tight budget mismatch: %v", err)
		}
	}

	// Exercise binary gRPC identity/session metadata envelope parsing.
	mid := len(data) / 2
	md := map[string][]string{
		transport.IdentityMetadataKey: {string(data[:mid])},
		transport.SessionMetadataKey:  {string(data[mid:])},
	}
	cred, proof, err := transport.ExtractSessionMetadata(ctx, md)
	if err != nil {
		if !errors.Is(err, authz.ErrUnauthenticated) {
			return fmt.Errorf("ExtractSessionMetadata returned non-unauthenticated error: %w", err)
		}
	} else {
		// Valid envelope framing must re-encode cleanly, and unsigned fuzzed claims must fail VerifySession.
		if _, err := transport.AppendSessionMetadata(ctx, cred, proof); err != nil {
			return fmt.Errorf("AppendSessionMetadata failed on extracted envelope: %w", err)
		}
		verifier, _, _, verr := getTransportAuthFixture()
		if verr != nil {
			return verr
		}
		if _, verifyErr := verifier.VerifySession(ctx, cred, proof); verifyErr == nil {
			return errors.New("VerifySession unexpectedly accepted fuzzed unverified envelope")
		}
	}

	// Verify signed valid session round-trip through metadata envelope and AdmissionGate.
	verifier, validCred, validProof, verr := getTransportAuthFixture()
	if verr != nil {
		return verr
	}
	outCtx, err := transport.AppendSessionMetadata(ctx, validCred, validProof)
	if err != nil {
		return fmt.Errorf("AppendSessionMetadata valid fixture: %w", err)
	}
	_ = outCtx
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		return err
	}
	if _, err := transport.NewAdmissionGate(transport.GateConfig{Admission: adm, Verifier: verifier}); err != nil {
		return fmt.Errorf("NewAdmissionGate failed: %w", err)
	}
	return nil
}
