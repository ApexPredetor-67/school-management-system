-- V12: notifications, fee payment records, database-backed profile pictures.
-- The app applies all of this automatically on start-up (ensure_v12_schema in app.py), so running this file is OPTIONAL.
-- It is provided for DBAs who prefer to apply schema changes by hand on PostgreSQL.

ALTER TABLE account ADD COLUMN IF NOT EXISTS profile_picture_data BYTEA;
ALTER TABLE account ADD COLUMN IF NOT EXISTS profile_picture_mime VARCHAR(40);
ALTER TABLE account ADD COLUMN IF NOT EXISTS profile_picture_version VARCHAR(16);

ALTER TABLE fee_payment ADD COLUMN IF NOT EXISTS paid_by_parent_id INTEGER REFERENCES parent(id) ON DELETE SET NULL;
ALTER TABLE fee_payment ADD COLUMN IF NOT EXISTS note VARCHAR(300);
CREATE INDEX IF NOT EXISTS ix_fee_payment_paid_by_parent_id ON fee_payment(paid_by_parent_id);

CREATE TABLE IF NOT EXISTS notification (
    id            SERIAL PRIMARY KEY,
    account_id    INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    kind          VARCHAR(30)  NOT NULL,
    level         VARCHAR(12)  NOT NULL DEFAULT 'info',
    title         VARCHAR(180) NOT NULL,
    body          TEXT         NOT NULL DEFAULT '',
    link          VARCHAR(255),
    student_id    INTEGER REFERENCES student(id) ON DELETE CASCADE,
    ref           VARCHAR(80),
    dedupe_key    VARCHAR(220) UNIQUE,
    created_at    TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    read_at       TIMESTAMP,
    resolved_at   TIMESTAMP,
    emailed_at    TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_notification_account_id ON notification(account_id);
CREATE INDEX IF NOT EXISTS ix_notification_kind ON notification(kind);
CREATE INDEX IF NOT EXISTS ix_notification_student_id ON notification(student_id);
CREATE INDEX IF NOT EXISTS ix_notification_ref ON notification(ref);
CREATE INDEX IF NOT EXISTS ix_notification_account_created ON notification(account_id, created_at);
CREATE INDEX IF NOT EXISTS ix_notification_account_unread ON notification(account_id, read_at);

-- One-time repair of the Nursery & LKG slab for 2026-27 (sheet: Term I blank, Terms II-IV = 19,700).
-- Only touches the untouched system-seeded row; the app also does this automatically.
UPDATE fee_structure SET term_i = 0, term_ii = 19700, term_iii = 19700, term_iv = 19700, total = 59100
 WHERE academic_session = '2026-27' AND class_group = 'Nursery & LKG' AND updated_by = 'system'
   AND term_i = 19700 AND term_ii = 19700 AND term_iii = 19700 AND term_iv = 0;
