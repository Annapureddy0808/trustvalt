"""Authentication and user validation schemas with strict field whitelisting."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.enums import UserRole


class StrictInputSchema(BaseModel):
    """Reject unknown fields (such as client-supplied role or user_id) to block mass assignment."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegisterRequest(StrictInputSchema):
    """User registration payload; role is never accepted from client input."""

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=10, max_length=128)


class LoginRequest(StrictInputSchema):
    """User login payload."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserPublicResponse(BaseModel):
    """Safe user profile representation omitting password hashes and internal state."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    created_at: datetime


class AuthResponse(BaseModel):
    """Response returned upon successful registration or login."""

    user: UserPublicResponse
    csrf_token: str


class CsrfTokenResponse(BaseModel):
    """CSRF token response bound to the active server-side session."""

    csrf_token: str


class LogoutResponse(BaseModel):
    """Logout confirmation response."""

    detail: str
