package metadata_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"canopy.local/canopy/internal/storage/metadata"
)

// statusObserver is the read-only portion of the metadata port used by this
// fixture. Backends require their own setup and independent qualification.
type statusObserver interface {
	GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error)
}

var _ statusObserver = (metadata.Port)(nil)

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

func verifyObservedStatus(observer statusObserver, scope metadata.Scope, key string, want metadata.PublicationStatus, wantErr error) error {
	got, err := observer.GetPublicationStatus(context.Background(), scope, key)
	if !errors.Is(err, wantErr) || (wantErr == nil && err != nil) {
		return fmt.Errorf("error = %v, want %v", err, wantErr)
	}
	if wantErr != nil {
		if got != (metadata.PublicationStatus{}) {
			return fmt.Errorf("error returned partial status: %+v", got)
		}
		return nil
	}
	if err := got.Validate(); err != nil {
		return fmt.Errorf("invalid status union: %v", err)
	}
	if got.State != want.State || got.Result != want.Result || !errors.Is(got.Failure, want.Failure) || (want.Failure == nil && got.Failure != nil) {
		return fmt.Errorf("status = %+v, want %+v", got, want)
	}
	return nil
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
			if err := verifyObservedStatus(observer, scope, tc.key, tc.want, tc.wantErr); err != nil {
				t.Fatal(err)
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
		"pending":   {status: pending},
		"unknown":   {status: unknown},
		"committed": {status: committed},
		"failed":    {status: failed},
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

func TestObservedStatusCheckRejectsViolations(t *testing.T) {
	publication := metadata.Publication{Repository: repoA(), Changeset: changesetA(t), ID: "fictional-publication", Event: "fictional-event"}
	committed := metadata.PublicationStatus{State: metadata.WriteCommitted, Result: publication}
	otherPub := publication
	otherPub.ID = "other-publication"

	observer := fakeStatusObserver{
		"partial-on-err":    {status: metadata.PublicationStatus{State: metadata.WritePending}, err: metadata.ErrUnavailable},
		"invalid-union":     {status: metadata.PublicationStatus{State: metadata.WritePending, Result: publication}},
		"uncertain-failure": {status: metadata.PublicationStatus{State: metadata.WriteFailed, Failure: errors.Join(metadata.ErrConflict, metadata.ErrUnavailable)}},
		"committed":         {status: committed},
		"failed-conflict":   {status: metadata.PublicationStatus{State: metadata.WriteFailed, Failure: metadata.ErrConflict}},
	}

	scope := metadata.Scope{Repository: repoA()}
	cases := []struct {
		name    string
		key     string
		want    metadata.PublicationStatus
		wantErr error
	}{
		{"partial status on error", "partial-on-err", metadata.PublicationStatus{}, metadata.ErrUnavailable},
		{"invalid status union", "invalid-union", metadata.PublicationStatus{State: metadata.WritePending}, nil},
		{"mixed uncertain failure", "uncertain-failure", metadata.PublicationStatus{State: metadata.WriteFailed, Failure: metadata.ErrConflict}, nil},
		{"mismatched committed tuple", "committed", metadata.PublicationStatus{State: metadata.WriteCommitted, Result: otherPub}, nil},
		{"mismatched failure sentinel", "failed-conflict", metadata.PublicationStatus{State: metadata.WriteFailed, Failure: metadata.ErrInvalidArgument}, nil},
		{"unexpected missing error", "missing", metadata.PublicationStatus{State: metadata.WritePending}, nil},
		{"missing expected error", "committed", metadata.PublicationStatus{}, metadata.ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyObservedStatus(observer, scope, tc.key, tc.want, tc.wantErr); err == nil {
				t.Fatalf("expected violation for %s, got nil error", tc.name)
			}
		})
	}
}
