import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    """Return a lower-case hostname or raise ValueError (no scheme, path, port or wildcard)."""
    domain = value.strip().lower().rstrip(".")
    if not domain or len(domain) > 253:
        raise ValueError("Enter a domain such as app.example.com")
    labels = domain.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise ValueError(
            "Enter only the host name, for example app.example.com "
            "(no https://, path, port or wildcard)"
        )
    return domain


class ProtectedSystemCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=50)
    domain: str = Field(min_length=1, max_length=255)
    service: str = Field(default="web", min_length=1, max_length=100)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip()
        if not _NAME.match(value):
            raise ValueError(
                "Name may use letters, digits, '.', '_' and '-' (1-50 characters)"
            )
        return value

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        return normalize_domain(value)

    @field_validator("service")
    @classmethod
    def _service(cls, value: str) -> str:
        return value.strip().lower()


class ProtectedSystemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    domain: str
    service: str
    token_prefix: str
    created_by: str
    created_at: datetime
    revoked_at: datetime | None
    last_event_at: datetime | None
    event_count: int
    is_active: bool


class ProtectedSystemWithToken(ProtectedSystemResponse):
    """Returned once, when a token is created or rotated."""

    token: str
