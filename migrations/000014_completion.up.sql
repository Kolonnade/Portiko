-- The hash of the single-use secret given to the browser that completed the
-- request. Only that browser may collect the code. Nullable, so a version that
-- does not know the column keeps working beside one that does; a request
-- completed without a secret is refused by the new version and starts again.
ALTER TABLE auth_requests ADD COLUMN completion_hash TEXT;
