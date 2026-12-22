# Accounts without email

Creating an account, and recovering one, normally start with an emailed code. A site that embeds the provider can stand in for that step: it checks a secret of its own, such as a one-time invite link, and **approves** the browser that presented it. A small self-hosted site then needs no mail service.

```go
p, err := provider.New(ctx, cfg, provider.Options{NoMail: true, RegistrationPolicy: policy})

// In the site's own same-origin POST handler, after checking its link:
err = p.ApproveRegistration(w, r, email)    // then redirect to sign in with prompt=create
err = p.ApproveRecovery(w, r, subject)      // then redirect to sign in with prompt=login
```

The sign-in page then opens on "Create a passkey" (or a password, with `PASSWORDS=allow`) for that address.

## What an approval is

- **A cookie, never a URL.** 256 random bits, `HttpOnly`, `SameSite=Lax`, limited to the provider's path. It lasts 30 minutes and ends when an account is created or recovered with it.
- **Spent only by the provider's own pages.** `POST /accounts/v1/register/approved` checks the origin, as the password endpoints do.
- **Not a code.** No code exists for it, so `register/verify` never accepts one, and an emailed code's token is never accepted as an approval.

## The rules

- **`ApproveRegistration` never opens an existing account.** An address on an account is `ErrAddressInUse`; send the person to sign in. If the address is taken after the approval, finishing fails and the account is unchanged.
- **It asks the `RegistrationPolicy`** when it is spent, so withdrawing an invite also stops people already approved.
- **`ApproveRecovery` opens one named account.** Treat a link that leads to it like a password: make it for one account, short-lived and single-use. It doesn't follow the address if that moves to another account. The new passkey or password is under the [recovery hold](recovery.md), and the recovery is audited.
- **Nobody proved the address.** Sites get `email_verified: false` for an account made this way. If email is turned on later, whoever reads that inbox can recover the account, as with any address, so a mistyped address is worth correcting first.

## `NoMail`

- The sign-in page offers no emailed code. It tells people to ask whoever runs the site for a link.
- `register/start` and `emails/add` answer `403 registration_refused`.
- Notices of new passkeys, passwords and addresses are dropped. The audit trail still records the changes.
- No code or address is written to the log, unlike the development mailer used when `SMTP_HOST` is empty.
