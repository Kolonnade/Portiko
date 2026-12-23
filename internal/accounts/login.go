package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Kolonnade/Portiko/internal/passkey"
	"github.com/Kolonnade/Portiko/internal/store"
)

// StartLogin issues an assertion challenge.
//
// The ceremony is always discoverable: allowCredentials is empty whether or not
// the address exists or has passkeys, so the response is identical in every
// case and the endpoint is not an enumeration oracle — a caller cannot tell
// whether an address has an account, and no account's credential ids are
// disclosed. Every passkey here is a resident key, so a discoverable ceremony
// offers the right ones. The email, when given, is used only to charge the
// per-address rate limit (see provider.emailFromQuery); FinishLogin resolves
// the account from the assertion's credential id, not from it.
func (s *Service) StartLogin(ctx context.Context, email string) (*protocol.CredentialAssertion, error) {
	_ = email
	options, sessionData, err := s.wa.BeginDiscoverableLogin()
	if err != nil {
		logStep(ctx, "login: beginning assertion", err)
		return nil, ErrAuthFailed
	}

	blob, merr := encodeSession(sessionData)
	if merr != nil {
		return nil, merr
	}
	if err := s.db.Create(ctx, store.Challenge{
		Challenge:   []byte(sessionData.Challenge),
		Purpose:     "authentication",
		UserID:      nil,
		SessionData: blob,
		ExpiresAt:   time.Now().Add(ChallengeTTL),
	}); err != nil {
		logStep(ctx, "login: storing challenge", err)
		return nil, ErrAuthFailed
	}
	return options, nil
}

// FinishLogin verifies an assertion and returns the account behind it.
//
// The account is resolved by credential ID, which works for both the scoped and
// the discoverable path — the assertion's rawID identifies the credential
// regardless of how the ceremony was started.
func (s *Service) FinishLogin(ctx context.Context, challenge []byte, response *protocol.ParsedCredentialAssertionData) (*store.User, *SignIn, error) {
	stored, err := s.db.ConsumeChallenge(ctx, challenge, "authentication")
	if err != nil {
		logStep(ctx, "login: consuming challenge", err)
		return nil, nil, ErrAuthFailed
	}

	sd, err := decodeSession(stored.SessionData)
	if err != nil {
		logStep(ctx, "login: decoding session data", err)
		return nil, nil, ErrAuthFailed
	}

	cred, err := s.db.ByCredentialID(ctx, response.RawID)
	if errors.Is(err, store.ErrNotFound) {
		logStep(ctx, "login: unknown credential", err)
		return nil, nil, ErrUnknownCredential
	}
	if err != nil {
		logStep(ctx, "login: resolving credential", err)
		return nil, nil, ErrAuthFailed
	}
	user, err := s.db.ByID(ctx, cred.UserID)
	if err != nil || !user.Active {
		logStep(ctx, "login: loading account", err)
		return nil, nil, ErrAuthFailed
	}

	creds, err := s.db.ByUser(ctx, user.ID)
	if err != nil {
		logStep(ctx, "login: loading credentials", err)
		return nil, nil, ErrAuthFailed
	}
	wc := make([]webauthn.Credential, 0, len(creds))
	for _, c := range creds {
		wc = append(wc, c.ToWebAuthn())
	}

	// A discoverable ceremony carries no UserID in its session data, so supply
	// the resolved account's handle. go-webauthn checks the assertion's
	// userHandle against it, which is the binding ShortLinks could not make
	// because it never stored the handle.
	if len(sd.UserID) == 0 {
		sd.UserID = cred.UserHandle
	}

	waUser := &passkey.User{
		ID: user.ID, Handle: cred.UserHandle,
		Name: user.DisplayName, Display: user.DisplayName, Credentials: wc,
	}
	validated, err := s.wa.ValidateLogin(waUser, sd, response)
	if err != nil {
		// The likeliest cause here is a Backup Eligible mismatch: the flag
		// recorded at enrollment must equal the one in this assertion.
		logStep(ctx, "login: validating assertion", err)
		return nil, nil, ErrAuthFailed
	}

	next, cloneWarning := passkey.NextSignCount(cred.SignCount, validated.Authenticator.SignCount)
	if cloneWarning {
		logStep(ctx, "login: sign count did not advance (possible clone)", nil)
	}
	if err := s.db.RecordLogin(ctx, cred.CredentialID, next, validated.Flags.BackupState); err != nil {
		logStep(ctx, "login: recording login", err)
	}
	if err := s.db.TouchLogin(ctx, user.ID); err != nil {
		logStep(ctx, "login: touching account", err)
	}
	return user, &SignIn{AMR: AMR(cred.BackupEligible), RestrictedUntil: activeHold(cred.RestrictedUntil)}, nil
}
