from ..auth import _send_email


def send_report(recipient: str, subject: str, body: str) -> None:
    _send_email(recipient, subject, body)
