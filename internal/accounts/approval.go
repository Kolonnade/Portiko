package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/Kolonnade/Portiko/internal/store"
)

// ApprovalTTL is how long an approved browser has to finish.
const ApprovalTTL = 30 * time.Minute

// ErrAddressInUse refuses to approve a new account for an address that already
// has one.
var ErrAddressInUse = errors.New("that address already has an account")

// ApproveRegistration records that whoever holds the returned token may create
// an account for email without a code. An address on an account is
// ErrAddressInUse; one registered later, before the token is spent, fails when
// the account is inserted, because an address belongs to one account.
func (s *Service) ApproveRegistration(ctx context.Context, email string) (string, time.Time, error) {
	email = store.NormalizeEmail(email)
	if !validEmail(email) {
		return "", time.Time{}, ErrInvalidEmail
	}
	taken, err := s.db.EmailInUse(ctx, email)
	if err != nil {
		return "", time.Time{}, err
	}
	if taken {
		return "", time.Time{}, ErrAddressInUse
	}
	return s.approve(ctx, email, "registration", 0)
}

// ApproveRecovery records that whoever holds the returned token may add a
// passkey, or set the password, on the account with this subject. The new
// credential is under the RecoveryHold, as after an emailed code.
func (s *Service) ApproveRecovery(ctx context.Context, subject string) (string, time.Time, error) {
	u, err := s.db.BySubject(ctx, subject)
	if err != nil {
		return "", time.Time{}, err
	}
	if !u.Active {
		return "", time.Time{}, store.ErrNotFound
	}
	email, err := s.db.PrimaryEmail(ctx, u.ID)
	if err != nil {
		return "", time.Time{}, err
	}
	return s.approve(ctx, email, "recovery", u.ID)
}

func (s *Service) approve(ctx context.Context, email, purpose string, userID int64) (string, time.Time, error) {
	token, err := newToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := time.Now().Add(ApprovalTTL)
	// No code: VerifyPendingCode never accepts a row that has none.
	return token, expires, s.db.CreatePending(ctx, store.PendingRegistration{
		Email: email, Token: token, Purpose: purpose, Approved: true, UserID: userID, ExpiresAt: expires,
	})
}

// Approved returns the live approval token names, or store.ErrNotFound.
func (s *Service) Approved(ctx context.Context, token string) (*store.PendingRegistration, error) {
	if token == "" {
		return nil, store.ErrNotFound
	}
	p, err := s.db.PendingByToken(ctx, token)
	if err != nil {
		return nil, err
	}
	if !p.Approved {
		return nil, store.ErrNotFound
	}
	return p, nil
}

// BeginApproved exchanges an approval for creation options, as VerifyCode does
// an emailed code. It can be called again until a ceremony finishes.
func (s *Service) BeginApproved(ctx context.Context, token string) (*VerifiedRegistration, error) {
	pending, err := s.Approved(ctx, token)
	if err != nil {
		logStep(ctx, "register: loading an approval", err)
		return nil, ErrAuthFailed
	}
	return s.beginEnrollment(ctx, pending)
}
