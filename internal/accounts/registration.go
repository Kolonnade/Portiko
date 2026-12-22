package accounts

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/Kolonnade/Portiko/internal/config"
	"github.com/Kolonnade/Portiko/internal/mailer"
	"github.com/Kolonnade/Portiko/internal/passkey"
	"github.com/Kolonnade/Portiko/internal/store"
)

// StartRegistration accepts an email and sends a one-time code.
//
// It returns nothing about the account either way. An address that is already
// registered gets the same response, and is sent a sign-in code rather than a
// registration code — so the response cannot be used to discover who has an
// account, and a genuine user who forgot they registered still gets in.
//
// A NEW account must be allowed by the registration policy when the embedder
// set one, otherwise by the registration mode (see mayRegister). A policy
// refusal is returned as *RefusedError so the page can show its message.
// When it is not, nothing is stored and nothing is sent, but the caller sees the same
// silence as every other case. An address that already has an account never
// needs it: that path is recovery, and recovery is never gated on whether
// registration is open (docs/recovery.md §5).
func (s *Service) StartRegistration(ctx context.Context, email, bootstrapCode string) error {
	email = store.NormalizeEmail(email)
	if email == "" {
		return nil // Still silent: an empty address reveals nothing either.
	}

	code, err := newCode()
	if err != nil {
		return err
	}
	token, err := newToken()
	if err != nil {
		return err
	}

	purpose := "registration"
	_, err = s.db.ByIdentifier(ctx, "email", email)
	switch {
	case err == nil:
		// The address already has an account, so this is really a recovery:
		// enroll another passkey onto the existing user rather than refusing.
		purpose = "recovery"
	case errors.Is(err, store.ErrNotFound):
		// A new address: the registration path.
	default:
		// Not "no account": a transient failure must never send an existing
		// member to the registration policy.
		logStep(ctx, "register: looking up the account", err)
		return err
	}
	if purpose == "registration" {
		if s.policy != nil {
			// The embedding site decides, instead of REGISTRATION. Only here,
			// for an address with no account: recovery never reaches the hook.
			if err := s.checkPolicy(ctx, email); err != nil {
				return err
			}
		} else if !s.mayRegister(bootstrapCode) {
			logStep(ctx, "register: refusing a new account (closed, or without the bootstrap code)", nil)
			return nil // Same silence: no row, no mail, no hint.
		}
	}

	ttl := CodeTTL
	if purpose == "recovery" {
		ttl = RecoveryCodeTTL
	}
	if err := s.db.CreatePending(ctx, store.PendingRegistration{
		Email:     email,
		Token:     token,
		Code:      code,
		Purpose:   purpose,
		ExpiresAt: time.Now().Add(ttl),
	}); err != nil {
		logStep(ctx, "register: creating pending registration", err)
		return nil // Still generic to the caller.
	}

	if err := s.mailer.SendCode(email, code); err != nil {
		logStep(ctx, "register: sending code", err)
	}
	return nil
}

// checkPolicy asks the registration policy about a new address. It returns a
// *RefusedError to deny, or to fail closed when the policy errors.
func (s *Service) checkPolicy(ctx context.Context, email string) error {
	allowed, message, err := s.policy(ctx, email)
	if err != nil {
		logStep(ctx, "register: registration policy failed; refusing the new account", err)
		return &RefusedError{Message: FailedPolicy}
	}
	if !allowed {
		slog.InfoContext(ctx, "registration refused by policy")
		if message == "" {
			message = DefaultRefusal
		}
		return &RefusedError{Message: message}
	}
	return nil
}

// VerifiedRegistration is the result of exchanging a code for a ceremony.
//
// Token names the verified code. It finishes the ceremony with a password
// instead of a passkey (FinishPasswordEnrollment), so it is handed to the
// caller only when passwords are allowed.
type VerifiedRegistration struct {
	Token   string
	Email   string
	Purpose string
	Options *protocol.CredentialCreation
}

// VerifyCode exchanges a one-time code for WebAuthn creation options.
func (s *Service) VerifyCode(ctx context.Context, email, code string) (*VerifiedRegistration, error) {
	pending, err := s.db.VerifyPendingCode(ctx, email, code)
	if err != nil {
		logStep(ctx, "register: verifying code", err)
		// The cause rides along for the provider's sign-in events; the HTTP
		// answer stays generic.
		return nil, fmt.Errorf("%w: %w", ErrAuthFailed, err)
	}
	return s.beginEnrollment(ctx, pending)
}

// beginEnrollment starts the ceremony a verified code or an approval allows.
func (s *Service) beginEnrollment(ctx context.Context, pending *store.PendingRegistration) (*VerifiedRegistration, error) {
	// Registration may have been closed since the code was sent. Ask again, and
	// answer like a bad code so nothing new is revealed.
	if pending.Purpose == "registration" && s.policy != nil {
		if err := s.checkPolicy(ctx, pending.Email); err != nil {
			if derr := s.db.DeletePending(ctx, pending.Token); derr != nil {
				logStep(ctx, "register: deleting a refused pending registration", derr)
			}
			return nil, ErrAuthFailed
		}
	}

	var user *passkey.User
	switch pending.Purpose {
	case "recovery":
		// Recovery attaches a new credential to the EXISTING account: same user
		// id, same handle. Minting a new handle here would enroll a passkey the
		// account's discoverable login could never match.
		existing, err := s.db.ByIdentifier(ctx, "email", pending.Email)
		if err != nil {
			logStep(ctx, "register: loading account for recovery", err)
			return nil, ErrAuthFailed
		}
		if !pending.For(existing.ID) {
			logStep(ctx, "register: the approved account no longer holds the address", nil)
			return nil, ErrAuthFailed
		}
		creds, err := s.db.ByUser(ctx, existing.ID)
		if err != nil {
			logStep(ctx, "register: loading credentials for recovery", err)
			return nil, ErrAuthFailed
		}
		handle := []byte(nil)
		if len(creds) > 0 {
			handle = creds[0].UserHandle
		} else {
			// An account with a password and no passkey yet: its first
			// passkey gets the account's first handle.
			if handle, err = passkey.NewUserHandle(); err != nil {
				return nil, err
			}
		}
		name := s.passkeyName(existing)
		user = &passkey.User{
			ID: existing.ID, Handle: handle,
			Name: name, Display: name,
		}
	default:
		handle, err := passkey.NewUserHandle()
		if err != nil {
			return nil, err
		}
		name := s.passkeyName(nil)
		user = &passkey.User{Handle: handle, Name: name, Display: name}
	}

	options, sessionData, err := s.wa.BeginRegistration(user, passkey.RegistrationOptions()...)
	if err != nil {
		logStep(ctx, "register: beginning registration", err)
		return nil, ErrAuthFailed
	}

	blob, err := encodeSession(sessionData)
	if err != nil {
		return nil, err
	}
	if err := s.db.Create(ctx, store.Challenge{
		Challenge:   []byte(sessionData.Challenge),
		Purpose:     "registration",
		PendingTok:  &pending.Token,
		SessionData: blob,
		ExpiresAt:   time.Now().Add(ChallengeTTL),
	}); err != nil {
		logStep(ctx, "register: storing challenge", err)
		return nil, ErrAuthFailed
	}

	return &VerifiedRegistration{
		Token: pending.Token, Email: pending.Email,
		Purpose: pending.Purpose, Options: options,
	}, nil
}

// FinishRegistration verifies the attestation and creates or extends the
// account.
//
// Everything after the challenge is consumed happens in one transaction inside
// the store, so a failure part-way leaves no orphaned user, identifier or
// credential.
func (s *Service) FinishRegistration(ctx context.Context, challenge []byte, response *protocol.ParsedCredentialCreationData, caller Caller) (*store.User, *SignIn, error) {
	// Consume first: a DELETE ... RETURNING makes the challenge single-use, and
	// doing it before the expensive verification means a replayed attestation
	// cannot even be attempted twice.
	stored, err := s.db.ConsumeChallenge(ctx, challenge, "registration")
	if err != nil {
		logStep(ctx, "register: consuming challenge", err)
		return nil, nil, ErrAuthFailed
	}

	sessionData, err := decodeSession(stored.SessionData)
	if err != nil {
		logStep(ctx, "register: decoding session data", err)
		return nil, nil, ErrAuthFailed
	}

	pending, err := s.db.PendingByToken(ctx, derefString(stored.PendingTok))
	if err != nil {
		logStep(ctx, "register: loading pending registration", err)
		return nil, nil, ErrAuthFailed
	}

	// Only the handle is checked against the session here; the name was fixed
	// when the creation options were issued.
	user := &passkey.User{Handle: sessionData.UserID}
	credential, err := s.wa.CreateCredential(user, sessionData, response)
	if err != nil {
		logStep(ctx, "register: creating credential", err)
		return nil, nil, ErrAuthFailed
	}

	rec := passkey.StoredCredential{
		CredentialID: credential.ID,
		PublicKey:    credential.PublicKey,
		UserHandle:   sessionData.UserID,
		AAGUID:       credential.Authenticator.AAGUID,
		SignCount:    credential.Authenticator.SignCount,
		// Both flags are captured HERE, at enrollment, and Backup Eligible is
		// never written again. go-webauthn compares the stored BE against every
		// later assertion; recording it as false for a synced passkey lets the
		// credential enroll and then fail every single login.
		BackupEligible: credential.Flags.BackupEligible,
		BackupState:    credential.Flags.BackupState,
		RPID:           s.cfg.WebAuthnRPID,
	}

	var user2 *store.User
	recovered := pending.Purpose == "recovery"
	if recovered {
		existing, err := s.db.ByIdentifier(ctx, "email", pending.Email)
		if err != nil {
			logStep(ctx, "register: loading account to extend", err)
			return nil, nil, ErrAuthFailed
		}
		if !pending.For(existing.ID) {
			logStep(ctx, "register: the approved account no longer holds the address", nil)
			return nil, nil, ErrAuthFailed
		}
		rec.UserID = existing.ID
		hold := time.Now().Add(RecoveryHold).UTC()
		rec.RestrictedUntil = &hold
		if err := s.db.Insert(ctx, rec); err != nil {
			logStep(ctx, "register: inserting recovery credential", err)
			return nil, nil, ErrAuthFailed
		}
		user2 = existing
	} else {
		user2, err = s.db.FinishRegistration(ctx, pending.Email, !pending.Approved, rec, sessionData.UserID)
		if err != nil {
			logStep(ctx, "register: finishing registration", err)
			return nil, nil, ErrAuthFailed
		}
	}

	if err := s.db.DeletePending(ctx, pending.Token); err != nil {
		logStep(ctx, "register: deleting pending registration", err)
	}
	s.recordEnrollment(ctx, user2, rec, recovered, caller)
	return user2, &SignIn{AMR: AMR(rec.BackupEligible), RestrictedUntil: activeHold(rec.RestrictedUntil)}, nil
}

// recordEnrollment leaves the trail a passkey enrollment owes the account
// holder: an audit row either way, and — when the account already existed — a
// notice to the address that authorized it.
//
// Both halves run after the credential is committed and neither can fail the
// ceremony. The passkey is already enrolled by this point; refusing the sign-in
// because a notice could not be sent would leave the holder with a passkey on
// their account AND no way in, which is strictly worse than a logged failure.
//
// The notice goes only to an account that already existed. A first registration
// is someone sitting in the flow who has just read the code: telling them what
// they are doing teaches them to ignore the message that matters.
func (s *Service) recordEnrollment(ctx context.Context, u *store.User, rec passkey.StoredCredential, recovered bool, caller Caller) {
	name := passkey.AuthenticatorName(rec.AAGUID)
	detail := map[string]any{"recovery": recovered}
	if aaguid := passkey.FormatAAGUID(rec.AAGUID); aaguid != "" {
		detail["aaguid"] = aaguid
	}
	if name != "" {
		detail["authenticator"] = name
	}
	// credential.added is written for a first registration too. An audit trail
	// with a hole where the account began is one an investigation cannot read
	// backwards from.
	s.db.Audit(ctx, store.AuditEvent{
		UserID: &u.ID, Action: store.AuditCredentialAdded,
		IP: caller.IP, UserAgent: caller.UserAgent, Detail: detail,
	})
	if !recovered {
		return
	}
	s.db.Audit(ctx, store.AuditEvent{
		UserID: &u.ID, Action: store.AuditAccountRecovered,
		IP: caller.IP, UserAgent: caller.UserAgent, Detail: detail,
	})

	// The primary address, not the address the code was sent to. They are the
	// same today, because recovery resolves the account from a verified email —
	// but once an account can hold a second address, the notice must reach the
	// one the holder actually reads, not the one the attacker chose.
	to, err := s.db.PrimaryEmail(ctx, u.ID)
	if err != nil {
		logStep(ctx, "register: finding the address to notify of a new passkey", err)
		return
	}
	if err := s.mailer.SendPasskeyAdded(to, mailer.PasskeyNotice{
		When:          time.Now(),
		Authenticator: name,
		ReviewURL:     s.cfg.Issuer + "/",
	}); err != nil {
		logStep(ctx, "register: sending the new-passkey notice", err)
	}
}

// passkeyName is the user name and display name a new passkey is created with.
//
// Never the email address: the provider shows this in every account picker and
// password manager the passkey syncs to. The profile name is used when there
// is one; otherwise the service name, until the holder sets a name and the
// profile page signals the change to the provider.
func (s *Service) passkeyName(u *store.User) string {
	if u != nil && u.DisplayName != "" {
		return u.DisplayName
	}
	return s.cfg.ServiceName
}

// mayRegister reports whether a new account may be created with this code.
//
// In "code" mode the bootstrap code is required for every new account, not
// only the first: "first account only" would reopen sign-up to anyone the
// moment the operator enrolled, which is exactly the deployment the code
// exists to close.
func (s *Service) mayRegister(code string) bool {
	switch s.cfg.RegistrationMode() {
	case config.RegistrationOpen:
		return true
	case config.RegistrationCode:
		want := s.cfg.BootstrapCode
		// An embedder can build a Config that skips Load's checks; "code"
		// with no code is closed, never open.
		return want != "" && subtle.ConstantTimeCompare([]byte(code), []byte(want)) == 1
	default:
		return false
	}
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
