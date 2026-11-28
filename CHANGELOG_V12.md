# V12 — fees, notifications, results center, logo, fixes

## What changed (by request)
| Fig | Problem | Fix |
|---|---|---|
| 1 | Admin → People & Accounts → Students page 2 had only a "Next" link, so you could not go back | New shared pager (`templates/_pager.html`): First / Previous / numbered pages / Next / Last, keeps `q`, `role`, filters. Used on People & Accounts, Teachers, Fee Center, Payment records, Notifications, Results. Out-of-range pages clamp to the last page. Overview mode shows "View all →"; list views have "← All lists". |
| 2 | Results never showed: nothing in the UI could publish them | **Results Center** (`/results`): per class-section cards showing marks completeness, missing students, Publish / Unpublish / "Publish all ready". Students **and** their parents see the same published marks (`/my/results`) with subject bars, grades, pass/needs-attention and the report-card PDF; both are notified together. |
| 3 | Logo missing | Logo on login, landing, error, audit pages, sidebar, dashboard hero, fee hero, results, receipts; favicon + apple-touch-icon everywhere via `_head.html`. Small optimised logo files (the original was 591 KB). |
| 4 | Fee reminder system | See "Fee system" below. |
| 5 | Profile picture lost after refresh | Pictures are stored **in the database** (Render's disk is wiped on restart). Templates no longer trust the old file-path column. |

## Fee system
* **Fee Center** (`/admin/fees`, admin): term tabs, collection ring, paid / pending / overdue / "no parent linked" tiles, per-class progress, filters, record payment dialog, "Remind now", Excel of unpaid.
* **Payment records** (`/admin/fees/payments`): permanent record — who paid (parent), student, term, amount, method, receipt, received-by. Excel export.
* **Student ledger** (`/admin/fees/student/<id>`) and printable **receipts**.
* **Reminder engine** (rules in `fee_logic.py`, unit-tested): one reminder per calendar month while a term's window is open, a last call in the final 3 days, a monthly overdue notice after the fine date. Sent **only** to the parent account(s) linked to the child. Fully paid → reminders resolved and never recreated. Every notification has a unique dedupe key, so nothing is ever sent twice.
* **My Fees** (`/fees`, parent/student): hero with next due + countdown, per-child term stepper, status chips, progress bars, payment history, receipts, confetti when everything is paid.
* **Face-scan alert**: when a child scans in, only their linked parent(s) get "🏫 <child> reached school at 8:12 AM" (or "arrived late"), once per day; the scanner screen shows how many parents were notified.
* **Notifications**: bell with unread badge + pop-up toasts, `/notifications` page with filters. Optional e-mail (set `SMTP_HOST`, `SMTP_FROM`, …).
* Fee sheet corrected: Nursery & LKG = Term I blank, Terms II–IV ₹19,700 (was billed I–III).
* **Not tracked**: terms that closed before the portal went live (default: first run date) never trigger reminders. Editable in Fee Structure.

## Other bugs found and fixed
* `student_order` used PostgreSQL-only `~` → crashed on local SQLite. Now dialect-aware.
* Admin could open the marks page but `/api/marks` returned 403 for admins. Fixed.
* Students/parents could read **unpublished** marks through `/results` and its exports. Now staff-only.
* `attendance_scan` ran the same student query twice.
* Missing `SECRET_KEY` logs a warning (random key = everyone logged out on every restart).
* Uploads capped by `MAX_UPLOAD_MB` (default 16).
* `ensure_v12_schema()` adds new columns/tables to an existing Postgres on start-up (`db.create_all()` never alters tables).

## New files
`fee_logic.py`, `notify_email.py`, `image_utils.py`, `static/portal.css`, `static/js/portal.js`, `static/branding/{logo-512,logo-192,logo-96,logo-64}.png`, `static/branding/favicon.ico`, `migrations/014_v12_notifications_fee_records_avatars.sql`, `tests/*`, `.gitignore`, templates: `_head, _pager, _fee_child, _fee_dash, _fee_pay_dialog, fees_family, fee_center, fee_student, fee_payments, fee_structure, fee_receipt, notifications`.

## Modified files
`app.py`, `models.py`, templates: `base, dashboard, login, error, landing, accounts, teachers, students, account, results, my_results, attendance_scan, audit_login, audit_view`.

## Setup after deploying
1. Render → Environment: set `SECRET_KEY` (keep it fixed). Optional: `SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM`, `CRON_TOKEN`, `FEE_TRACKING_START=YYYY-MM-DD`.
2. **Link parents to students** (People & Accounts → create parent account with the child's admission number). Your student list shows "0 parents linked" — nobody can be reminded until this is done. Fee Center's "Can't be reminded" tile counts them.
3. Free Render services sleep. Reminders are created when anyone opens the site; for guaranteed daily delivery ping `https://<site>/internal/cron/fee-reminders?token=<CRON_TOKEN>` once a day from a free cron service.
4. Existing avatars stored on disk are gone after Render's last restart; users upload once more and it now persists.

## Tests
`python -m pytest tests -q` → fee rules (phases, monthly/last-call/overdue schedule, wording, ₹ formatting), avatar processing, template and route integrity.
