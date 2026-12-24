//go:build darwin || linux

package treepages

import (
	"bytes"
	"context"

	"canopy.local/canopy/internal/derived"
)

// MutationStore adapts a private treepages.Staging store for bounded
// bottom-up TREE candidate mutations. Every read and compare-if-absent write
// goes through Staging's path-confined, authorized filesystem operations.
// Staging never confers graph validity, retention, publication or access.
type MutationStore struct {
	staging *Staging
}

// NewMutationStore wraps an initialized private Staging store.
func NewMutationStore(staging *Staging) (*MutationStore, error) {
	if staging == nil || staging.root == nil {
		return nil, ErrInvalidArgument
	}
	return &MutationStore{staging: staging}, nil
}

// GetCandidate reads one syntax/digest-verified candidate frame. Context/graph
// checks remain the caller's responsibility.
func (m *MutationStore) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	if m == nil || m.staging == nil {
		return nil, ErrInvalidArgument
	}
	return m.staging.GetCandidate(ctx, id)
}

// PutCandidate persists one candidate frame with atomic compare-if-absent.
// Existing identical bytes are reused without replacing the inode; mismatched
// bytes return ErrCorruptData.
func (m *MutationStore) PutCandidate(ctx context.Context, id derived.TreePageID, frame []byte) error {
	_, err := m.StageCandidate(ctx, id, frame)
	return err
}

// StageCandidate persists one candidate frame with compare-if-absent and
// returns its private CandidateID.
func (m *MutationStore) StageCandidate(ctx context.Context, id derived.TreePageID, frame []byte) (CandidateID, error) {
	if m == nil || m.staging == nil || id.Validate() != nil || len(frame) < 24 || len(frame) > derived.MaxTreePageBytes {
		return CandidateID{}, ErrInvalidArgument
	}
	return m.staging.Stage(ctx, id, bytes.NewReader(frame))
}
