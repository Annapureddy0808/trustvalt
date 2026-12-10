"""Domain enumerations shared across models, schemas, and security services."""

import enum


class UserRole(str, enum.Enum):
    """Application authorization role assigned strictly server-side."""

    USER = "USER"
    ADMIN = "ADMIN"


class SharePermission(str, enum.Enum):
    """Exact two primary sharing permission levels supported by TrustVault."""

    VIEW = "VIEW"
    DOWNLOAD = "DOWNLOAD"


class ShareStatus(str, enum.Enum):
    """Lifecycle state of a document share record."""

    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


class AuditOutcome(str, enum.Enum):
    """Security outcome recorded for each audit event."""

    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"


class AuditAction(str, enum.Enum):
    """Canonical security-relevant audit actions."""

    REGISTER = "REGISTER"
    LOGIN = "LOGIN"
    LOGIN_FAILED = "LOGIN_FAILED"
    LOGOUT = "LOGOUT"
    UPLOAD = "UPLOAD"
    SHARE = "SHARE"
    REVOKE = "REVOKE"
    VIEW = "VIEW"
    DOWNLOAD = "DOWNLOAD"
    DELETE = "DELETE"
    AUDIT_VIEW = "AUDIT_VIEW"
    ACCESS_DENIED = "ACCESS_DENIED"
    SHARE_DENIED = "SHARE_DENIED"
    REVOKE_DENIED = "REVOKE_DENIED"
    DELETE_DENIED = "DELETE_DENIED"
    AUDIT_DENIED = "AUDIT_DENIED"
