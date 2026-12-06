"""Unrelated helpers: a confirm-password check and a reset-token comparison are not credential lookups."""
import hmac


def same_password(password, confirm_password):
    return password == confirm_password


def token_ok(expected, given):
    return hmac.compare_digest(expected, given)
