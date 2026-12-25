//go:build darwin || linux

package blob

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
)

const (
	// Canonical objects-v1 whole-frame delivery ceilings matching authz defaults.
	maxWholeFrameBytes   uint64 = 67108886 // 64 MiB payload + 22-byte header
	maxWholeEncodedBytes uint64 = 71303168 // 68 MiB encoded representation
	maxExpansionRatio    uint64 = 64       // 64:1 max GZIP expansion
)

func validateWholeBlobSpec(frame uint64, spec authz.AdmissionObject) error {
	if frame > maxWholeFrameBytes || spec.InputBytes > maxWholeEncodedBytes {
		return authz.ErrAdmissionLimit
	}
	switch spec.Compression {
	case authz.AdmissionRaw:
		if frame != spec.InputBytes {
			return authz.ErrAdmissionInvalid
		}
	case authz.AdmissionGZIP:
		minInput := frame / maxExpansionRatio
		if frame%maxExpansionRatio != 0 {
			minInput++
		}
		if spec.InputBytes < minInput {
			return authz.ErrAdmissionLimit
		}
	default:
		return authz.ErrAdmissionInvalid
	}
	return nil
}

// DecodeBlobEnvelope validates a whole-object delivery into PRIVATE, UNVERIFIED
// staging. It is not an upload parser: objects-v1 uploads accept RAW only. spec
// is normalized metadata, not protobuf enum numbers or the local CBLOB header.
// The caller must authenticate/authorize first, own an admitted request, reserve
// physical staging capacity, and discard all staging bytes on ANY error. Only a
// nil error permits the caller to accept the staged frame; this function does
// not activate storage, issue completion tokens, or authorize delivery.
//
// IAM-10 enforces RAW/single-member GZIP, exact input/output lengths, whole-frame
// caps, expansion ratio, cancellation, and per-request resource accounting. Its
// fixed copy buffer plus the gzip window and this 22-byte header/hash state do
// not grow with blob size. The staging writer must not buffer without a bound.
// The permit remains caller-owned until processing and cleanup finish. Readers
// and writers must provide deadlines for blocking I/O; no goroutine is spawned.
//
// This primitive validates blobs only. Changeset semantic validation and wiring
// into durable storage/services are separate integration work, not acceptance
// implied by successful decoding here.
func DecodeBlobEnvelope(ctx context.Context, permit *authz.AdmissionPermit, dst io.Writer, src io.Reader, id model.BlobID, spec authz.AdmissionObject) (uint64, error) {
	if ctx == nil || permit == nil || dst == nil || src == nil || id.Validate() != nil || spec.Kind != model.BlobKind || !spec.Whole {
		return 0, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := permit.Reserve(authz.AdmissionCost{}); err != nil {
		return 0, err
	}
	if err := model.ValidatePayloadLength(spec.Kind, spec.PayloadBytes); err != nil {
		return 0, errors.Join(ErrResourceExhausted, err)
	}
	frame := spec.PayloadBytes + 22 // validated format maximum prevents overflow
	if err := validateWholeBlobSpec(frame, spec); err != nil {
		return 0, err
	}
	// Admission is finite bookkeeping, not physical disk allocation. Reserve
	// before copying; whole delivery must not omit staging as an upload would not.
	if err := permit.Reserve(authz.AdmissionCost{authz.AdmissionStagingBytes: frame}); err != nil {
		return 0, err
	}
	checked := &blobFrameWriter{dst: dst, id: id, payload: spec.PayloadBytes, frame: frame, digest: sha256.New()}
	n, err := permit.CopyObject(ctx, checked, src, spec)
	if err != nil {
		return 0, err
	}
	if n != frame || checked.written != frame || checked.headerBytes != len(checked.header) {
		return 0, ErrCorruptData
	}
	var digest [32]byte
	copy(digest[:], checked.digest.Sum(nil))
	if digest != id.TypedID().Digest() {
		return 0, ErrCorruptData
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// Confirm permit and any bound VerifiedSession remain valid before acceptance.
	if err := permit.Reserve(authz.AdmissionCost{}); err != nil {
		return 0, err
	}
	return spec.PayloadBytes, nil
}

type blobFrameWriter struct {
	dst         io.Writer
	id          model.BlobID
	payload     uint64
	frame       uint64
	header      [22]byte
	headerBytes int
	written     uint64
	digest      hash.Hash
}

func (w *blobFrameWriter) validateHeaderPrefix() error {
	const magic = "CANOPY\x00OBJ\x00"
	magicLen := min(w.headerBytes, len(magic))
	if string(w.header[:magicLen]) != magic[:magicLen] {
		return ErrCorruptData
	}
	if w.headerBytes >= 13 && binary.BigEndian.Uint16(w.header[11:13]) != w.id.TypedID().Version() {
		return ErrCorruptData
	}
	if w.headerBytes >= 14 && model.ObjectKind(w.header[13]) != w.id.TypedID().Kind() {
		return ErrCorruptData
	}
	if w.headerBytes == len(w.header) {
		length := binary.BigEndian.Uint64(w.header[14:])
		if length != w.payload {
			return ErrCorruptData
		}
		if err := model.ValidateObjectHeader(binary.BigEndian.Uint16(w.header[11:13]), model.ObjectKind(w.header[13]), length, w.id.TypedID()); err != nil {
			return errors.Join(ErrCorruptData, err)
		}
	}
	return nil
}

func (w *blobFrameWriter) Write(p []byte) (int, error) {
	if uint64(len(p)) > w.frame-w.written {
		return 0, ErrCorruptData
	}
	if w.headerBytes < len(w.header) {
		w.headerBytes += copy(w.header[w.headerBytes:], p)
		if err := w.validateHeaderPrefix(); err != nil {
			return 0, err
		}
	}
	// Only full successful writes can lead to acceptance. CopyObject rejects
	// invalid/short writer counts and preserves all writer errors.
	n, err := w.dst.Write(p)
	if n > 0 && n <= len(p) {
		w.digest.Write(p[:n])
		w.written += uint64(n)
	}
	return n, err
}
