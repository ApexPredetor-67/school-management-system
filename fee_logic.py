"""Pure fee rules for DAV PS KKP (no Flask / database imports, so it is easy to unit-test).

Everything the reminder engine needs to *decide* lives here:
  * the 2026-27 fee table and payment windows (taken from the school's fee-structure sheet)
  * which phase an unpaid term is in (upcoming / open / last call / overdue / not tracked)
  * which reminder, if any, is due today (one per calendar month, plus a last call and overdue notices)
  * the wording of the notifications

The Flask app stores the results; this module never touches the database.
"""
from datetime import date

# ---------------------------------------------------------------------------
# Fee table (Fig. 4 of the school's 2026-27 fee structure)
# ---------------------------------------------------------------------------
FEE_CLASS_GROUPS = ['Nursery & LKG', 'UKG to IV', 'V to IX', 'X', 'XI & XII']
FEE_TERM_LABELS = [('term_i', 'TERM-I'), ('term_ii', 'TERM-II'), ('term_iii', 'TERM-III'), ('term_iv', 'TERM-IV')]
TERM_ORDER = [k for k, _ in FEE_TERM_LABELS]
TERM_LABEL = dict(FEE_TERM_LABELS)

# Nursery & LKG pay nothing in Term I ("---" in the sheet) and 19,700 in Terms II, III and IV.
# (Earlier builds had this as 19700/19700/19700/0, which billed Term I and never Term IV.)
DEFAULT_FEE_STRUCTURE_2026_27 = {
    'Nursery & LKG': (0, 19700, 19700, 19700),
    'UKG to IV': (14775, 14775, 14775, 14775),
    'V to IX': (15480, 15480, 15480, 15480),
    'X': (16395, 16395, 16395, 16395),
    'XI & XII': (17700, 17700, 17700, 17700),
}
# term_key: (label, payment window opens, window closes, fine charged from)
DEFAULT_FEE_PAYMENT_WINDOWS_2026_27 = {
    'term_i': ('1st Term', date(2026, 4, 16), date(2026, 6, 25), date(2026, 6, 26)),
    'term_ii': ('2nd Term', date(2026, 7, 1), date(2026, 9, 25), date(2026, 9, 26)),
    'term_iii': ('3rd Term', date(2026, 10, 1), date(2026, 12, 25), date(2026, 12, 26)),
    'term_iv': ('4th Term', date(2027, 1, 1), date(2027, 2, 20), date(2027, 2, 21)),
}

LAST_CALL_DAYS = 3          # "last call" reminder goes out when this many days (or fewer) remain
PAID_TOLERANCE = 0.005


# ---------------------------------------------------------------------------
# Small formatting helpers
# ---------------------------------------------------------------------------
def inr(amount, symbol='₹'):
    """Format with Indian digit grouping: 65580 -> ₹65,580, 123456 -> ₹1,23,456."""
    try:
        value = float(amount or 0)
    except (TypeError, ValueError):
        value = 0.0
    negative = value < 0
    value = abs(value)
    whole = int(value)
    frac = round(value - whole, 2)
    if frac >= 1:
        whole += 1
        frac = 0
    digits = str(whole)
    if len(digits) > 3:
        head, tail = digits[:-3], digits[-3:]
        groups = []
        while len(head) > 2:
            groups.insert(0, head[-2:])
            head = head[:-2]
        if head:
            groups.insert(0, head)
        digits = ','.join(groups + [tail])
    out = f'{symbol}{digits}'
    if frac > PAID_TOLERANCE:
        out += f'.{int(round(frac * 100)):02d}'
    return ('-' if negative else '') + out


def fmt_date(d):
    return d.strftime('%d %b %Y').lstrip('0') if d else ''


def fmt_short(d):
    return d.strftime('%d %b').lstrip('0') if d else ''


def month_key(d):
    return f'{d.year:04d}-{d.month:02d}'


def plural(n, word):
    return f'{n} {word}' + ('' if n == 1 else 's')


# ---------------------------------------------------------------------------
# Term state
# ---------------------------------------------------------------------------
def payment_state(amount, paid):
    """paid / partial / unpaid / na for one term."""
    amount = float(amount or 0)
    paid = float(paid or 0)
    if amount <= PAID_TOLERANCE:
        return 'na'
    if paid >= amount - PAID_TOLERANCE:
        return 'paid'
    return 'partial' if paid > PAID_TOLERANCE else 'unpaid'


def term_phase(today, payment_start, payment_end, fine_from, tracking_start=None):
    """Where an UNPAID term sits on the calendar.

    legacy    - the window closed before the school started tracking fees in this system
    upcoming  - window has not opened yet
    open      - window is open, plenty of time
    last_call - window closes in LAST_CALL_DAYS days or fewer
    overdue   - the fine has started
    """
    if tracking_start is not None and payment_end < tracking_start:
        return 'legacy'
    if today < payment_start:
        return 'upcoming'
    if today >= fine_from:
        return 'overdue'
    if (payment_end - today).days <= LAST_CALL_DAYS:
        return 'last_call'
    return 'open'


def days_left(today, payment_end):
    return (payment_end - today).days


def status_chip(state, phase):
    """What the parent / admin sees as the status badge."""
    if state == 'na':
        return {'key': 'na', 'label': 'No fee', 'tone': 'muted'}
    if state == 'paid':
        return {'key': 'paid', 'label': 'Paid', 'tone': 'green'}
    partial = state == 'partial'
    if phase == 'overdue':
        return {'key': 'overdue', 'label': 'Overdue' + (' · part paid' if partial else ''), 'tone': 'red'}
    if phase == 'last_call':
        return {'key': 'due_soon', 'label': 'Due soon' + (' · part paid' if partial else ''), 'tone': 'yellow'}
    if phase == 'open':
        return {'key': 'due', 'label': 'Part paid' if partial else 'Due', 'tone': 'blue'}
    if phase == 'upcoming':
        return {'key': 'upcoming', 'label': 'Part paid' if partial else 'Upcoming', 'tone': 'muted'}
    return {'key': 'legacy', 'label': 'Part paid' if partial else 'Not tracked', 'tone': 'muted'}


def countdown_text(phase, today, payment_start, payment_end, fine_from):
    if phase == 'upcoming':
        n = (payment_start - today).days
        return f'Opens in {plural(n, "day")}'
    if phase == 'open' or phase == 'last_call':
        n = days_left(today, payment_end)
        if n <= 0:
            return 'Last day to pay without fine' if n == 0 else 'Closing'
        return f'{plural(n, "day")} left'
    if phase == 'overdue':
        n = max(0, (today - fine_from).days) + 1
        return f'Overdue by {plural(n, "day")}'
    return ''


def current_term_key(today, windows):
    """windows: {term_key: (payment_start, payment_end, fine_from)}. The latest term that has started,
    or the first term when none has."""
    chosen = None
    for key in TERM_ORDER:
        w = windows.get(key)
        if w and w[0] <= today:
            chosen = key
    return chosen or (TERM_ORDER[0] if TERM_ORDER else None)


def paid_on_time(paid_date, payment_end):
    return paid_date is not None and paid_date <= payment_end


# ---------------------------------------------------------------------------
# Reminder schedule
# ---------------------------------------------------------------------------
def reminder_plan(phase, today):
    """The ONE reminder that is due today for an unpaid term, as (cycle_key, stage), else None.

    * window open  -> one reminder per calendar month ("asks for the term fee every month")
    * last call    -> a single reminder in the last few days
    * overdue      -> one notice per calendar month until it is paid
    The cycle key is part of the notification's dedupe key, so a parent never gets the same
    reminder twice, and the moment the term is paid no new reminder is produced.
    """
    if phase == 'open':
        return (f'm{month_key(today)}', 'monthly')
    if phase == 'last_call':
        return ('last', 'last_call')
    if phase == 'overdue':
        return (f'o{month_key(today)}', 'overdue')
    return None


# ---------------------------------------------------------------------------
# Wording
# ---------------------------------------------------------------------------
def compose_fee_message(stage, student_name, term_label, amount, paid, balance, payment_end, fine_from, today):
    """-> (title, body, level)"""
    first = (student_name or 'your child').split()[0].title() if student_name else 'your child'
    part = f' ({inr(paid)} of {inr(amount)} paid so far)' if paid and paid > PAID_TOLERANCE else ''
    if stage == 'overdue':
        return (f'⚠️ {term_label} fee overdue — {first}',
                f'{inr(balance)} for {student_name} ({term_label}) is overdue since {fmt_date(fine_from)}{part}. '
                f'A late fine applies as per school policy. Please pay at the school office at the earliest.',
                'danger')
    if stage == 'last_call':
        n = max(0, days_left(today, payment_end))
        when = 'today is the last day' if n == 0 else f'only {plural(n, "day")} left'
        return (f'⏳ Last call — {term_label} fee for {first}',
                f'{inr(balance)} is still due for {student_name} ({term_label}); {when} to pay without fine '
                f'(window closes {fmt_date(payment_end)}){part}.',
                'warning')
    n = days_left(today, payment_end)
    return (f'💰 {term_label} fee reminder — {first}',
            f'{inr(balance)} is due for {student_name} ({term_label}){part}. Please pay by {fmt_date(payment_end)} '
            f'to avoid the late fine — {plural(max(n, 0), "day")} left.',
            'info')


def compose_payment_message(student_name, term_label, amount_paid, balance, receipt_no):
    first = (student_name or 'your child').split()[0].title() if student_name else 'your child'
    if balance <= PAID_TOLERANCE:
        return (f'✅ {term_label} fee paid — {first}',
                f'{inr(amount_paid)} received for {student_name} ({term_label}). Receipt {receipt_no}. '
                f'All clear for this term — thank you! 🎉',
                'success')
    return (f'✅ Payment received — {first}',
            f'{inr(amount_paid)} received for {student_name} ({term_label}). Receipt {receipt_no}. '
            f'Balance remaining: {inr(balance)}.',
            'success')
