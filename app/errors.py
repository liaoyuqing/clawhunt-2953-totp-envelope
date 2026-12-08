"""Domain errors and their HTTP representation."""

from __future__ import annotations


class AppError(Exception):
    """A predictable failure rendered as ``{"code": ..., "message": ...}``.

    ``code`` is the stable machine readable value asserted by clients and by
    the automated acceptance tests.  Messages never contain a secret, a
    password, or a TOTP code.
    """

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def not_authenticated() -> AppError:
    return AppError(401, "not_authenticated", "A valid access token is required.")


def invalid_token() -> AppError:
    return AppError(401, "invalid_token", "The access token is invalid or expired.")


def totp_setup_expired() -> AppError:
    return AppError(
        400,
        "totp_setup_expired",
        "The pending TOTP secret expired. Start the setup again.",
    )


def invalid_totp_code() -> AppError:
    return AppError(400, "invalid_totp_code", "The TOTP code is not valid.")


def totp_code_reused() -> AppError:
    return AppError(
        400,
        "totp_code_reused",
        "This TOTP code was already used. Wait for the next code.",
    )


def invalid_password() -> AppError:
    return AppError(401, "invalid_password", "The login password is not valid.")


def totp_required_role() -> AppError:
    return AppError(
        403,
        "totp_required_role",
        "This role must keep TOTP enabled; disabling is not allowed.",
    )


def totp_setup_required() -> AppError:
    return AppError(
        403,
        "totp_setup_required",
        "Complete TOTP setup before using other endpoints.",
    )


def totp_already_enabled() -> AppError:
    return AppError(409, "totp_already_enabled", "TOTP is already enabled.")


def totp_not_enabled() -> AppError:
    return AppError(409, "totp_not_enabled", "TOTP is not enabled for this account.")


def disable_credentials_required() -> AppError:
    return AppError(
        422,
        "validation_error",
        "Both the current TOTP code and the login password are required.",
    )


def conflicting_disable_credentials() -> AppError:
    return AppError(
        400,
        "invalid_credentials",
        "Body and header credentials disagree.",
    )


def totp_state_inconsistent() -> AppError:
    return AppError(
        409,
        "totp_state_inconsistent",
        "The account flag and the stored TOTP record disagree.",
    )
