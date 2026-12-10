package auth

import (
	"context"

	"github.com/Sydekse/authpad/internal/database"
	"github.com/Sydekse/authpad/internal/domain/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// FactorRepo manages MFA factors.
type FactorRepo struct {
	db *database.AuthDB
}

func NewFactorRepo(db *database.AuthDB) *FactorRepo {
	return &FactorRepo{db: db}
}

func (r *FactorRepo) Create(ctx context.Context, f *auth.Factor) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO factors (id, user_id, factor_type, secret_enc, verified, label, credential_id, public_key, sign_count, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, f.ID, f.UserID, f.FactorType, f.SecretEnc, f.Verified, f.Label, f.CredentialID, f.PublicKey, f.SignCount, f.CreatedAt)
	return err
}

// factorColumns and scanFactor keep every factor read complete. A list that
// skipped secret_enc made login reject every valid TOTP code.
const factorColumns = `id, user_id, factor_type, COALESCE(secret_enc, ''), COALESCE(verified, false), COALESCE(label, ''), COALESCE(credential_id, ''), COALESCE(public_key, ''), COALESCE(sign_count, 0), COALESCE(created_at, 'epoch')`

func scanFactor(row pgx.Row) (auth.Factor, error) {
	var f auth.Factor
	err := row.Scan(&f.ID, &f.UserID, &f.FactorType, &f.SecretEnc, &f.Verified, &f.Label, &f.CredentialID, &f.PublicKey, &f.SignCount, &f.CreatedAt)
	return f, err
}

func (r *FactorRepo) ListByUserID(ctx context.Context, userID uuid.UUID) ([]auth.Factor, error) {
	rows, err := r.db.Query(ctx, `SELECT `+factorColumns+` FROM factors WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auth.Factor
	for rows.Next() {
		f, err := scanFactor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (r *FactorRepo) GetByID(ctx context.Context, id uuid.UUID) (*auth.Factor, error) {
	f, err := scanFactor(r.db.QueryRow(ctx, `SELECT `+factorColumns+` FROM factors WHERE id = $1`, id))
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &f, nil
}

func (r *FactorRepo) Delete(ctx context.Context, id, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx, `DELETE FROM factors WHERE id = $1 AND user_id = $2`, id, userID)
	return err
}

// Confirm marks an unconfirmed factor verified and replaces the user's
// recovery codes with codeHashes, in one transaction. It reports false, and
// changes nothing, when the factor was already verified.
func (r *FactorRepo) Confirm(ctx context.Context, id, userID uuid.UUID, codeHashes []string) (bool, error) {
	confirmed := false
	err := pgx.BeginFunc(ctx, r.db, func(tx pgx.Tx) error {
		res, err := tx.Exec(ctx, `UPDATE factors SET verified = true WHERE id = $1 AND user_id = $2 AND verified IS NOT TRUE`, id, userID)
		if err != nil || res.RowsAffected() == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		for _, h := range codeHashes {
			if _, err := tx.Exec(ctx, `INSERT INTO mfa_recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)`, uuid.New(), userID, h); err != nil {
				return err
			}
		}
		confirmed = true
		return nil
	})
	return confirmed && err == nil, err
}

// UseTOTPStep records step as the factor's newest accepted TOTP step. It
// reports false when that step or a later one was already accepted.
func (r *FactorRepo) UseTOTPStep(ctx context.Context, id uuid.UUID, step int64) (bool, error) {
	res, err := r.db.Exec(ctx, `UPDATE factors SET last_used_step = $2 WHERE id = $1 AND last_used_step < $2`, id, step)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() > 0, nil
}

// SealSecret replaces a legacy plaintext TOTP secret with its sealed form,
// unless the row has changed since it was read.
func (r *FactorRepo) SealSecret(ctx context.Context, id uuid.UUID, plaintext, sealed string) error {
	_, err := r.db.Exec(ctx, `UPDATE factors SET secret_enc = $1 WHERE id = $2 AND secret_enc = $3`, sealed, id, plaintext)
	return err
}

// UseRecoveryCode spends one unused recovery code whose hash is any of
// codeHashes.
func (r *FactorRepo) UseRecoveryCode(ctx context.Context, userID uuid.UUID, codeHashes []string) (bool, error) {
	res, err := r.db.Exec(ctx, `
		UPDATE mfa_recovery_codes SET used = true WHERE user_id = $1 AND code_hash = ANY($2) AND used = false
	`, userID, codeHashes)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() > 0, nil
}

func (r *FactorRepo) DeleteRecoveryCodes(ctx context.Context, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = $1`, userID)
	return err
}
