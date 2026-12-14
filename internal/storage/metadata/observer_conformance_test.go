package metadata_test

import (
	"context"
	"errors"
	"testing"

	"canopy.local/canopy/internal/storage/metadata"
)

// statusObserver is the read-only portion of the metadata port used by this
// fixture. Backends require their own setup and independent qualification.
type statusObserver interface {
	GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error)
}

type scriptedStatus struct {
	status metadata.PublicationStatus
	err    error
}

type fakeStatusObserver map[string]scriptedStatus

func (f fakeStatusObserver) GetPublicationStatus(_ context.Context, _ metadata.Scope, key string) (metadata.PublicationStatus, error) {
	if result, ok := f[key]; ok {
		return result.status, result.err
	}
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}

// checkObservedStatuses is reusable with a read-only observer and explicitly
// seeded expectations. It checks the result union as well as the exact outcome;
// it does not assert persistence, authorization, or database behavior.
func checkObservedStatuses(t *testing.T, observer statusObserver, scope metadata.Scope, cases []struct {
	key     string
	want    metadata.PublicationStatus
	wantErr error
}) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			got, err := observer.GetPublicationStatus(context.Background(), scope, tc.key)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if got != (metadata.PublicationStatus{}) {
					t.Fatalf("error returned partial status: %+v", got)
				}
				return
			}
			if err := got.Validate(); err != nil {
				t.Fatalf("invalid status union: %v", err)
			}
			if got.State != tc.want.State || got.Result != tc.want.Result || !errors.Is(got.Failure, tc.want.Failure) || (tc.want.Failure == nil && got.Failure != nil) {
				t.Fatalf("status = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestScriptedPublicationStatusObserver(t *testing.T) {
	publication := metadata.Publication{Repository: repoA(), Changeset: changesetA(t), ID: "fictional-publication", Event: "fictional-event"}
	pending := metadata.PublicationStatus{State: metadata.WritePending}
	unknown := metadata.PublicationStatus{State: metadata.WriteUnknown}
	committed := metadata.PublicationStatus{State: metadata.WriteCommitted, Result: publication}
	failed := metadata.PublicationStatus{State: metadata.WriteFailed, Failure: metadata.ErrConflict}
	observer := fakeStatusObserver{
		"pending": {status: pending},
		"unknown": {status: unknown},
		"committed": {status: committed},
		"failed": {status: failed},
	}
	checkObservedStatuses(t, observer, metadata.Scope{Repository: repoA()}, []struct {
		key     string
		want    metadata.PublicationStatus
		wantErr error
	}{
		{"pending", pending, nil},
		{"unknown", unknown, nil},
		{"committed", committed, nil},
		{"failed", failed, nil},
		{"missing", metadata.PublicationStatus{}, metadata.ErrNotFound},
	})
}
