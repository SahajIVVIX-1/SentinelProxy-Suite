"""ORM models. Importing this package registers every table on Base.metadata."""

from sentinel_api.models.audit_event import AuditEvent, AuditResult
from sentinel_api.models.config import (
    AdaptiveSuggestion,
    AppliesTo,
    BlocklistEntry,
    BlocklistSource,
    ConfigMeta,
    DeviceAssignment,
    DnsUpstream,
    Job,
    JobStatus,
    PolicyProfile,
    SafeSearchRewrite,
    ScheduleAction,
    SettingsDocument,
    SuggestionStatus,
    UpstreamProtocol,
)
from sentinel_api.models.events import (
    CertEvent,
    DnsQuery,
    EngineLog,
    EngineStatus,
    LatencyHourly,
    ProxyRequest,
    StatsHourly,
)
from sentinel_api.models.login_attempt import LoginAttempt
from sentinel_api.models.mac_allowlist import MacAllowlistEntry
from sentinel_api.models.session import UserSession
from sentinel_api.models.user import Role, User

__all__ = [
    "AdaptiveSuggestion",
    "AppliesTo",
    "AuditEvent",
    "AuditResult",
    "BlocklistEntry",
    "BlocklistSource",
    "CertEvent",
    "ConfigMeta",
    "DeviceAssignment",
    "DnsQuery",
    "DnsUpstream",
    "EngineLog",
    "EngineStatus",
    "Job",
    "JobStatus",
    "LatencyHourly",
    "LoginAttempt",
    "MacAllowlistEntry",
    "PolicyProfile",
    "ProxyRequest",
    "Role",
    "SafeSearchRewrite",
    "ScheduleAction",
    "SettingsDocument",
    "StatsHourly",
    "SuggestionStatus",
    "UpstreamProtocol",
    "User",
    "UserSession",
]
