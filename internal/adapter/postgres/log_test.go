package postgres_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	pgadapter "github.com/secretli/server/internal/adapter/postgres"
	"github.com/secretli/server/internal/domain"
)

// Postgres writes the values of a violated constraint to its log, with the
// exact time. Taking an id twice is ordinary, a client repeating a request
// whose answer it lost, so it must not be an error to Postgres.
func TestATakenIDStaysOutOfThePostgresLog(t *testing.T) {
	pool := setupTestDB(t)
	repo := pgadapter.NewSecretRepo(pool)
	ctx := context.Background()
	now := moment(time.Now())

	secret := newTestSecret("taken-id-not-logged", now.Add(time.Hour))
	mustStartUpload(t, repo, "upload-1", secret, now.Add(time.Hour))
	again := newTestSecret("taken-id-not-logged", now.Add(time.Hour))
	again.StorageKey = domain.UploadStorageKey("upload-2")
	err := repo.StartUpload(ctx, again, &domain.Upload{
		SessionID: "upload-2", UploadTokenHash: "hash", ExpiresAt: now.Add(time.Hour), Lifetime: time.Hour,
	})
	if !errors.Is(err, domain.ErrDuplicate) {
		t.Fatalf("second upload: err = %v, want ErrDuplicate", err)
	}

	transfer := func() *domain.Transfer {
		return &domain.Transfer{
			TransferID: "transfer-id-not-logged", SenderTokenHash: "hash", Offer: []byte("offer"),
			OfferEK: []byte("key"), CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
		}
	}
	if err := repo.CreateTransfer(ctx, transfer(), 999, now); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	if err := repo.CreateTransfer(ctx, transfer(), 999, now); !errors.Is(err, domain.ErrDuplicate) {
		t.Fatalf("second transfer: err = %v, want ErrDuplicate", err)
	}

	logs, err := testDBContainer.Logs(ctx)
	if err != nil {
		t.Fatalf("read the postgres log: %v", err)
	}
	defer func() { _ = logs.Close() }()
	text, err := io.ReadAll(logs)
	if err != nil {
		t.Fatalf("read the postgres log: %v", err)
	}
	for _, id := range []string{"taken-id-not-logged", "transfer-id-not-logged"} {
		if strings.Contains(string(text), id) {
			t.Errorf("the postgres log holds %q", id)
		}
	}
}
