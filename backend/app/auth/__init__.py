"""Authentication, RBAC, and audit logging package."""
from app.auth.dependencies import (
    get_authorized_user,
    get_current_user,
    get_optional_current_user,
    record_audit_log,
    require_admin,
)
from app.auth.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

__all__ = [
    "create_access_token",
    "decode_access_token",
    "get_authorized_user",
    "get_current_user",
    "get_optional_current_user",
    "hash_password",
    "record_audit_log",
    "require_admin",
    "verify_password",
]
