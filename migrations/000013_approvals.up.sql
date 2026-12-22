-- An approval stands in for an emailed code: the embedding site vouched for
-- the browser (docs/approvals.md). Only a row with approved set can be spent
-- that way, so an emailed code's row still needs its code.
ALTER TABLE pending_registrations ADD COLUMN approved BOOLEAN NOT NULL DEFAULT FALSE;

-- The account an approved recovery is for. A code proves an address; an
-- approval names an account, and must not follow the address to another one.
ALTER TABLE pending_registrations ADD COLUMN user_id BIGINT REFERENCES users(id) ON DELETE CASCADE;

-- FALSE when the address was typed by someone the site vouched for and never
-- proved by a code. verified_at still says the address is in use as a sign-in
-- name; confirmed says whether sites may be told email_verified.
ALTER TABLE identifiers ADD COLUMN confirmed BOOLEAN NOT NULL DEFAULT TRUE;
