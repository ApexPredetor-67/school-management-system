"""Optional e-mail delivery for notifications (standard library only).

Disabled unless SMTP_HOST and SMTP_FROM are set, so the app works out of the box with in-app
notifications and gains e-mail the moment you add SMTP credentials on Render.

Environment variables
  SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASSWORD, SMTP_FROM
  SMTP_SECURITY = starttls (default) | ssl | none
  SCHOOL_NAME   (default "DAV PS KKP")
"""
import logging
import os
import smtplib
import ssl
import threading
from email.message import EmailMessage
from html import escape

log = logging.getLogger(__name__)


def email_enabled():
    return bool(os.getenv('SMTP_HOST', '').strip() and os.getenv('SMTP_FROM', '').strip())


def _build(to_addr, subject, body, link=None):
    school = os.getenv('SCHOOL_NAME', 'DAV PS KKP')
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = os.getenv('SMTP_FROM')
    msg['To'] = to_addr
    footer = f'\n\n— {school}'
    if link:
        footer = f'\n\nOpen: {link}{footer}'
    msg.set_content(body + footer)
    html_link = f'<p><a href="{escape(link)}">Open in the school portal</a></p>' if link else ''
    msg.add_alternative(
        f'<div style="font-family:Arial,sans-serif;max-width:520px;margin:auto;color:#142033">'
        f'<h3 style="margin:0 0 8px">{escape(subject)}</h3><p style="line-height:1.55">{escape(body)}</p>{html_link}'
        f'<hr style="border:0;border-top:1px solid #e5e9f0"><small style="color:#7b8798">{escape(school)}</small></div>',
        subtype='html')
    return msg


def send_email(to_addr, subject, body, link=None, timeout=10):
    """Send one message. Never raises; returns True on success."""
    if not email_enabled() or not (to_addr or '').strip():
        return False
    host = os.getenv('SMTP_HOST').strip()
    port = int(os.getenv('SMTP_PORT', '587') or 587)
    user, password = os.getenv('SMTP_USER', ''), os.getenv('SMTP_PASSWORD', '')
    security = os.getenv('SMTP_SECURITY', 'starttls').lower()
    try:
        msg = _build(to_addr.strip(), subject, body, link)
        if security == 'ssl':
            server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(host, port, timeout=timeout)
        with server:
            if security == 'starttls':
                server.starttls(context=ssl.create_default_context())
            if user:
                server.login(user, password)
            server.send_message(msg)
        return True
    except Exception:  # network/auth problems must never break the page or the scanner
        log.exception('E-mail delivery failed')
        return False


def send_email_async(to_addr, subject, body, link=None):
    """Fire-and-forget (used for face-scan alerts so the scanner never waits on SMTP)."""
    if not email_enabled() or not (to_addr or '').strip():
        return
    threading.Thread(target=send_email, args=(to_addr, subject, body, link), daemon=True).start()
