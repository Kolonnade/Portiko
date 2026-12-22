-- Approvals still open must not be left looking like emailed codes.
DELETE FROM pending_registrations WHERE approved;
ALTER TABLE pending_registrations DROP COLUMN approved, DROP COLUMN user_id;
ALTER TABLE identifiers DROP COLUMN confirmed;
