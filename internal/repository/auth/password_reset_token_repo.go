package auth

import (
	"context"
	"time"

	"github.com/Sydekse/authpad/internal/database"
	"github.com/Sydekse/authpad/internal/domain/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PasswordResetTokenRepo handles password_reset_tokens table in Auth DB.
type PasswordResetTokenRepo struct {
	db *database.AuthDB
}

// NewPasswordResetTokenRepo returns a new PasswordResetTokenRepo.
func NewPasswordResetTokenRepo(db *database.AuthDB) *PasswordResetTokenRepo {
	return &PasswordResetTokenRepo{db: db}
}

// Create inserts a password reset token.
func (r *PasswordResetTokenRepo) Create(ctx context.Context, t *auth.PasswordResetToken) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)
	`, t.ID, t.UserID, t.TokenHash, t.ExpiresAt, t.CreatedAt)
	return err
}

// Consume deletes an unexpired token and returns it, or nil if there is none.
// Of concurrent callers with the same token, exactly one gets it.
func (r *PasswordResetTokenRepo) Consume(ctx context.Context, tokenHash string) (*auth.PasswordResetToken, error) {
	var t auth.PasswordResetToken
	err := r.db.QueryRow(ctx, `
		DELETE FROM password_reset_tokens
		WHERE token_hash = $1 AND expires_at > NOW()
		RETURNING id, user_id, token_hash, expires_at, created_at
	`, tokenHash).Scan(&t.ID, &t.UserID, &t.TokenHash, &t.ExpiresAt, &t.CreatedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &t, nil
}

// DeleteByUserID removes every reset token of a user.
func (r *PasswordResetTokenRepo) DeleteByUserID(ctx context.Context, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx, `DELETE FROM password_reset_tokens WHERE user_id = $1`, userID)
	return err
}

// DeleteExpired removes expired tokens (can be called by a job).
func (r *PasswordResetTokenRepo) DeleteExpired(ctx context.Context, before time.Time) (int64, error) {
	res, err := r.db.Exec(ctx, `DELETE FROM password_reset_tokens WHERE expires_at < $1`, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected(), nil
}
