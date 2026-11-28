"""Unit tests for the pure fee rules. Run with:  python -m pytest tests -q"""
import os
import sys
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import fee_logic as f


# --- fee table matches the school's sheet (Fig. 4) -------------------------------------------
def test_fee_table_totals_match_the_school_sheet():
    expected_totals = {'Nursery & LKG': 59100, 'UKG to IV': 59100, 'V to IX': 61920, 'X': 65580, 'XI & XII': 70800}
    for group, terms in f.DEFAULT_FEE_STRUCTURE_2026_27.items():
        assert sum(terms) == expected_totals[group], group


def test_nursery_lkg_pay_nothing_in_term_one():
    t1, t2, t3, t4 = f.DEFAULT_FEE_STRUCTURE_2026_27['Nursery & LKG']
    assert (t1, t2, t3, t4) == (0, 19700, 19700, 19700)


def test_payment_windows_match_the_school_sheet():
    w = f.DEFAULT_FEE_PAYMENT_WINDOWS_2026_27
    assert w['term_i'][1:] == (date(2026, 4, 16), date(2026, 6, 25), date(2026, 6, 26))
    assert w['term_iv'][1:] == (date(2027, 1, 1), date(2027, 2, 20), date(2027, 2, 21))
    for key, (_, start, end, fine) in w.items():
        assert start < end < fine, key


# --- formatting -----------------------------------------------------------------------------
def test_inr_uses_indian_grouping():
    assert f.inr(0) == '₹0'
    assert f.inr(999) == '₹999'
    assert f.inr(14775) == '₹14,775'
    assert f.inr(65580) == '₹65,580'
    assert f.inr(123456) == '₹1,23,456'
    assert f.inr(12345678) == '₹1,23,45,678'
    assert f.inr(1500.5) == '₹1,500.50'
    assert f.inr(None) == '₹0'


def test_fmt_date_has_no_leading_zero():
    assert f.fmt_date(date(2026, 6, 5)) == '5 Jun 2026'
    assert f.fmt_short(date(2026, 12, 25)) == '25 Dec'


# --- payment state ---------------------------------------------------------------------------
def test_payment_state():
    assert f.payment_state(0, 0) == 'na'
    assert f.payment_state(1000, 0) == 'unpaid'
    assert f.payment_state(1000, 400) == 'partial'
    assert f.payment_state(1000, 1000) == 'paid'
    assert f.payment_state(1000, 1200) == 'paid'
    assert f.payment_state(1000, 999.999) == 'paid'


# --- phases ----------------------------------------------------------------------------------
S, E, FINE = date(2026, 10, 1), date(2026, 12, 25), date(2026, 12, 26)   # Term III


def phase(today, tracking=None):
    return f.term_phase(today, S, E, FINE, tracking)


def test_phase_boundaries():
    assert phase(date(2026, 9, 30)) == 'upcoming'
    assert phase(date(2026, 10, 1)) == 'open'
    assert phase(date(2026, 12, 21)) == 'open'       # 4 days left
    assert phase(date(2026, 12, 22)) == 'last_call'  # 3 days left
    assert phase(date(2026, 12, 25)) == 'last_call'  # last day
    assert phase(date(2026, 12, 26)) == 'overdue'
    assert phase(date(2027, 3, 1)) == 'overdue'


def test_terms_that_closed_before_tracking_began_are_legacy():
    tracking = date(2026, 11, 26)
    assert f.term_phase(date(2026, 11, 26), date(2026, 4, 16), date(2026, 6, 25), date(2026, 6, 26), tracking) == 'legacy'
    assert f.term_phase(date(2026, 11, 26), date(2026, 7, 1), date(2026, 9, 25), date(2026, 9, 26), tracking) == 'legacy'
    assert phase(date(2026, 11, 26), tracking) == 'open'  # Term III is still live


def test_gap_between_window_end_and_fine_is_still_last_call():
    # an admin may set the fine to start a few days after the window closes
    assert f.term_phase(date(2026, 12, 27), S, E, date(2026, 12, 30)) == 'last_call'


# --- reminder plan: monthly, last call, overdue ---------------------------------------------
def test_one_reminder_per_calendar_month_while_open():
    a = f.reminder_plan('open', date(2026, 10, 1))
    b = f.reminder_plan('open', date(2026, 10, 20))
    c = f.reminder_plan('open', date(2026, 11, 3))
    assert a == b == ('m2026-10', 'monthly')           # same key => deduped, parent gets it once
    assert c == ('m2026-11', 'monthly')                # next month => a fresh reminder
    assert a[0] != c[0]


def test_last_call_and_overdue_keys():
    assert f.reminder_plan('last_call', date(2026, 12, 23)) == ('last', 'last_call')
    assert f.reminder_plan('last_call', date(2026, 12, 25)) == ('last', 'last_call')
    assert f.reminder_plan('overdue', date(2026, 12, 28)) == ('o2026-12', 'overdue')
    assert f.reminder_plan('overdue', date(2027, 1, 2)) == ('o2027-01', 'overdue')


def test_no_reminder_for_upcoming_legacy_or_other_phases():
    assert f.reminder_plan('upcoming', date(2026, 9, 1)) is None
    assert f.reminder_plan('legacy', date(2026, 9, 1)) is None
    assert f.reminder_plan('anything-else', date(2026, 9, 1)) is None


def test_full_term_timeline_gives_expected_number_of_reminders():
    """Simulate every day of Term III for an unpaid family and count distinct reminders."""
    from datetime import timedelta
    sent, day = set(), date(2026, 9, 25)
    while day <= date(2027, 1, 31):
        plan = f.reminder_plan(phase(day), day)
        if plan:
            sent.add(plan[0])
        day += timedelta(days=1)
    # Oct, Nov, Dec monthly + last call + overdue Dec + overdue Jan
    assert sent == {'m2026-10', 'm2026-11', 'm2026-12', 'last', 'o2026-12', 'o2027-01'}


# --- chips / countdown -----------------------------------------------------------------------
def test_status_chip():
    assert f.status_chip('paid', 'overdue')['key'] == 'paid'
    assert f.status_chip('unpaid', 'overdue')['tone'] == 'red'
    assert f.status_chip('partial', 'overdue')['label'].startswith('Overdue')
    assert f.status_chip('unpaid', 'last_call')['key'] == 'due_soon'
    assert f.status_chip('unpaid', 'open')['key'] == 'due'
    assert f.status_chip('partial', 'open')['label'] == 'Part paid'
    assert f.status_chip('unpaid', 'upcoming')['key'] == 'upcoming'
    assert f.status_chip('unpaid', 'legacy')['label'] == 'Not tracked'
    assert f.status_chip('na', 'open')['key'] == 'na'


def test_countdown_text():
    assert f.countdown_text('open', date(2026, 12, 13), S, E, FINE) == '12 days left'
    assert f.countdown_text('last_call', date(2026, 12, 24), S, E, FINE) == '1 day left'
    assert f.countdown_text('last_call', E, S, E, FINE) == 'Last day to pay without fine'
    assert f.countdown_text('overdue', date(2026, 12, 26), S, E, FINE) == 'Overdue by 1 day'
    assert f.countdown_text('overdue', date(2026, 12, 29), S, E, FINE) == 'Overdue by 4 days'
    assert f.countdown_text('upcoming', date(2026, 9, 28), S, E, FINE) == 'Opens in 3 days'
    assert f.countdown_text('legacy', date(2026, 9, 28), S, E, FINE) == ''


def test_current_term_key():
    windows = {k: v[1:] for k, v in f.DEFAULT_FEE_PAYMENT_WINDOWS_2026_27.items()}
    assert f.current_term_key(date(2026, 3, 1), windows) == 'term_i'     # before the session
    assert f.current_term_key(date(2026, 5, 10), windows) == 'term_i'
    assert f.current_term_key(date(2026, 11, 26), windows) == 'term_iii'
    assert f.current_term_key(date(2027, 3, 30), windows) == 'term_iv'    # after the last window


def test_paid_on_time():
    assert f.paid_on_time(date(2026, 12, 25), E) is True
    assert f.paid_on_time(date(2026, 12, 26), E) is False
    assert f.paid_on_time(None, E) is False


# --- wording ---------------------------------------------------------------------------------
def test_fee_messages_name_the_child_amount_and_deadline():
    t, b, lvl = f.compose_fee_message('monthly', 'ADITHYA MANDALA', 'TERM-III', 16395, 0, 16395, E, FINE, date(2026, 11, 26))
    assert 'Adithya' in t and 'TERM-III' in t and lvl == 'info'
    assert '₹16,395' in b and '25 Dec 2026' in b and '29 days left' in b

    t, b, lvl = f.compose_fee_message('last_call', 'ADITHYA MANDALA', 'TERM-III', 16395, 0, 16395, E, FINE, date(2026, 12, 24))
    assert lvl == 'warning' and '1 day left' in b

    # amount 16,395 with 8,395 already paid leaves a balance of 8,000
    t, b, lvl = f.compose_fee_message('overdue', 'ADITHYA MANDALA', 'TERM-III', 16395, 8395, 8000, E, FINE, date(2026, 12, 30))
    assert lvl == 'danger' and 'overdue' in b.lower() and '₹8,000 for' in b
    assert '₹8,395 of ₹16,395 paid so far' in b


def test_payment_message_full_vs_partial():
    t, b, lvl = f.compose_payment_message('ADITHYA MANDALA', 'TERM-III', 16395, 0, 'R-1')
    assert lvl == 'success' and 'paid' in t.lower() and 'All clear' in b
    t, b, lvl = f.compose_payment_message('ADITHYA MANDALA', 'TERM-III', 6000, 10395, 'R-2')
    assert 'Balance remaining: ₹10,395' in b and 'All clear' not in b
