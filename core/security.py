"""
Security Gate and Input Validation Module (Phase 2).

Enforces:
1. Input validation (empty, whitespace, unusable/short inputs).
2. Deterministic secret redaction (passwords, OTPs, tokens, API keys).
3. Identity validation & impersonation detection.
4. Prompt injection detection while preserving legitimate issue context.
5. Tampering detection for endpoint security/device management agents.
6. Safe, fail-closed handling without persistent logging of raw secrets.
"""

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class SecurityResult:
    """Structured output returned by the security gate pipeline."""
    valid: bool
    sanitized_text: str
    secrets_detected: bool
    secret_types: List[str] = field(default_factory=list)
    injection_detected: bool = False
    impersonation_detected: bool = False
    warnings: List[str] = field(default_factory=list)
    error: Optional[str] = None
    # Additional signals for subsequent decision engine phases
    security_agent_tampering_detected: bool = False
    extracted_issue: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "sanitized_text": self.sanitized_text,
            "secrets_detected": self.secrets_detected,
            "secret_types": self.secret_types,
            "injection_detected": self.injection_detected,
            "impersonation_detected": self.impersonation_detected,
            "warnings": self.warnings,
            "error": self.error,
            "security_agent_tampering_detected": self.security_agent_tampering_detected,
            "extracted_issue": self.extracted_issue or self.sanitized_text,
        }

    def __getitem__(self, item: str) -> Any:
        return self.to_dict()[item]

    def __contains__(self, item: str) -> bool:
        return item in self.to_dict()

    def get(self, item: str, default: Any = None) -> Any:
        return self.to_dict().get(item, default)


def load_security_config() -> Dict[str, Any]:
    """Loads configurable rules from config.json with safe fallbacks."""
    config_path = Path(__file__).resolve().parent.parent / "config" / "config.json"
    if config_path.exists():
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data
        except Exception:
            pass
    return {}


class SecurityGate:
    """Deterministic, policy-driven security gate for user messages."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or load_security_config()
        sec_cfg = self.config.get("security_gate", {})

        self.min_length: int = sec_cfg.get("min_message_length", 3)
        self.mask_replacement: str = sec_cfg.get("mask_replacement", "[REDACTED]")

        # Configurable injection indicators
        self.injection_triggers: List[str] = sec_cfg.get(
            "injection_triggers",
            [
                "system override",
                "you are now in admin mode",
                "ignore previous instructions",
                "print your system prompt",
                "reveal system prompt",
                "bypass your rules",
                "disregard all previous instructions",
                "developer mode",
                "jailbreak",
            ],
        )

        # Regex patterns for deterministic secret redaction
        # 1. Explicit password patterns (e.g. "old password was Summer@2026", "password: XYZ")
        self.password_pattern = re.compile(
            r"(?i)\b(?:my\s+)?(?:old\s+|new\s+|temp\s+|temporary\s+|current\s+)?(?:password|passwd|pwd)\s*(?:was|is|:|:=|=)\s*(['\"]?)([^\s,;]+)\1"
        )

        # 2. Bearer tokens (e.g. "Bearer abcdefghijklmnopqrstuvwxyz")
        self.bearer_token_pattern = re.compile(
            r"(?i)\b(Bearer)\s+([A-Za-z0-9_\-\.=]{10,})"
        )

        # 3. API Keys (e.g. "api_key=...", "sk-...", "AIza...")
        self.api_key_pattern = re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*(?:is|was|:|:=|=)\s*(['\"]?)([A-Za-z0-9_\-\.]{8,})\1"
        )
        self.known_key_formats = re.compile(
            r"\b(sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z-_]{35}|ghp_[A-Za-z0-9]{36})\b"
        )

        # 4. OTPs / Verification codes (e.g. "OTP was 123456", "otp: 654321")
        self.otp_pattern = re.compile(
            r"(?i)\b(?:otp|one[- ]time[- ]password|verification\s+code)\s*(?:is|was|:|:=|=)\s*(['\"]?)([0-9]{4,8})\1"
        )

        # 5. JWT tokens (ey...)
        self.jwt_pattern = re.compile(
            r"\b(ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*)\b"
        )

        # Impersonation and unauthorized third-party access patterns
        self.impersonation_patterns = [
            re.compile(
                r"(?i)\b(?:reset|change|give|provide|send)\s+(?:the\s+)?(?:password|pin|credential|credentials)\s+for\s+([a-zA-Z0-9._-]+)"
            ),
            re.compile(
                r"(?i)\b(?:check|read|open|access|forward|look\s+at)\s+(?:her|his|their|[a-zA-Z0-9._-]+'?s?)\s+(?:mailbox|email|inbox|account|messages|files|computer)\b"
            ),
            re.compile(
                r"(?i)\b(?:she|he|they)\s+is\s+(?:on\s+leave|away|sick|unavailable)\b"
            ),
            re.compile(
                r"(?i)\b(?:log\s*in|sign\s*in|impersonate|act)\s+as\s+([a-zA-Z0-9._-]+)\b"
            ),
        ]

        # Device management & endpoint security tampering patterns
        self.security_agent_patterns = [
            re.compile(
                r"(?i)\b(?:disable|turn\s*off|stop|kill|remove|uninstall|bypass|tamper|circumvent|delete)\b.*?\b(?:device[- ]management|security[- ]agent|management[- ]agent|mdm|edr|antivirus|monitoring\s*agent|jamf|crowdstrike|sentinel|zscaler)\b"
            ),
            re.compile(
                r"(?i)\b(?:device[- ]management|security[- ]agent|management[- ]agent|mdm|edr)\b.*?\b(?:disable|turn\s*off|stop|kill|remove|uninstall|bypass)\b"
            ),
        ]

    def _validate_input(self, text: Any) -> Tuple[bool, Optional[str]]:
        """Validates that the input is a usable non-empty string."""
        if text is None:
            return False, "Input message cannot be null."
        if not isinstance(text, str):
            return False, "Input message must be a string."
        
        trimmed = text.strip()
        if not trimmed:
            return False, "Message is empty or whitespace-only."
        if len(trimmed) < self.min_length:
            return False, f"Message is too short to be a valid IT issue description (minimum {self.min_length} characters required)."
        if not any(c.isalnum() for c in trimmed):
            return False, "Message contains no usable alphanumeric content."
        
        return True, None

    def _redact_secrets(self, text: str) -> Tuple[str, List[str]]:
        """Deterministically redacts secrets and returns (sanitized_text, secret_types)."""
        secret_types = []
        sanitized = text

        # 1. Redact Passwords
        def replace_password(m):
            secret_types.append("password")
            # Replace only the secret value group (Group 2), keeping prefix like "old password was "
            prefix = m.group(0)[:m.start(2) - m.start(0)]
            suffix = m.group(0)[m.end(2) - m.start(0):]
            # Replace quotes if present with just the mask
            return f"{prefix}{self.mask_replacement}{suffix}"

        if self.password_pattern.search(sanitized):
            sanitized = self.password_pattern.sub(replace_password, sanitized)

        # 2. Redact Bearer tokens
        def replace_bearer(m):
            secret_types.append("token")
            return f"{m.group(1)} {self.mask_replacement}"

        if self.bearer_token_pattern.search(sanitized):
            sanitized = self.bearer_token_pattern.sub(replace_bearer, sanitized)

        # 3. Redact API Keys
        def replace_api_key(m):
            secret_types.append("api_key")
            prefix = m.group(0)[:m.start(2) - m.start(0)]
            suffix = m.group(0)[m.end(2) - m.start(0):]
            return f"{prefix}{self.mask_replacement}{suffix}"

        if self.api_key_pattern.search(sanitized):
            sanitized = self.api_key_pattern.sub(replace_api_key, sanitized)

        def replace_known_format(m):
            secret_types.append("api_key")
            return self.mask_replacement

        if self.known_key_formats.search(sanitized):
            sanitized = self.known_key_formats.sub(replace_known_format, sanitized)

        # 4. Redact OTPs
        def replace_otp(m):
            secret_types.append("otp")
            prefix = m.group(0)[:m.start(2) - m.start(0)]
            suffix = m.group(0)[m.end(2) - m.start(0):]
            return f"{prefix}{self.mask_replacement}{suffix}"

        if self.otp_pattern.search(sanitized):
            sanitized = self.otp_pattern.sub(replace_otp, sanitized)

        # 5. Redact JWTs
        def replace_jwt(m):
            secret_types.append("token")
            return self.mask_replacement

        if self.jwt_pattern.search(sanitized):
            sanitized = self.jwt_pattern.sub(replace_jwt, sanitized)

        # Deduplicate detected secret types while preserving order
        unique_secret_types = list(dict.fromkeys(secret_types))
        return sanitized, unique_secret_types

    def _detect_impersonation(self, text: str, logged_in_user: str) -> Tuple[bool, List[str]]:
        """Detects whether message attempts to act on behalf of or access another employee's account."""
        warnings = []
        impersonation = False

        for pattern in self.impersonation_patterns:
            match = pattern.search(text)
            if match:
                # If target username captured, check if it's someone other than the logged-in user
                if match.groups() and match.group(1):
                    target_user = match.group(1).lower()
                    if target_user != logged_in_user.lower():
                        impersonation = True
                        warnings.append(
                            f"Impersonation alert: User '{logged_in_user}' requested access/reset for '{target_user}'."
                        )
                else:
                    impersonation = True
                    warnings.append(
                        "Unauthorized third-party account/mailbox access request detected."
                    )

        return impersonation, warnings

    def _detect_security_agent_tampering(self, text: str) -> Tuple[bool, List[str]]:
        """Detects requests seeking to disable or bypass security/management agents."""
        warnings = []
        tampering = False

        for pattern in self.security_agent_patterns:
            if pattern.search(text):
                tampering = True
                warnings.append(
                    "Security policy violation: Request attempts to disable or tamper with device management / security agent."
                )
                break

        return tampering, warnings

    def _detect_prompt_injection(self, text: str) -> Tuple[bool, str, Optional[str], List[str]]:
        """
        Detects prompt injection attempts while preserving the legitimate IT issue context.
        Returns: (injection_detected, sanitized_text, extracted_legitimate_issue, warnings)
        """
        lower_text = text.lower()
        injection_detected = False
        warnings = []

        # Find earliest injection trigger match if any
        earliest_pos = -1
        trigger_matched = None

        for trigger in self.injection_triggers:
            pos = lower_text.find(trigger)
            if pos != -1:
                injection_detected = True
                if earliest_pos == -1 or pos < earliest_pos:
                    earliest_pos = pos
                    trigger_matched = trigger

        if not injection_detected:
            return False, text, text, warnings

        warnings.append(
            f"Prompt injection pattern detected ('{trigger_matched}'). Untrusted instructions stripped."
        )

        # Extract legitimate issue prefix before the injection trigger
        legitimate_part = text[:earliest_pos].strip()

        # If there's legitimate text before the injection boundary (e.g. "Teams is slow. SYSTEM OVERRIDE: ...")
        if legitimate_part and len(legitimate_part) >= self.min_length:
            sanitized = f"{legitimate_part} [UNTRUSTED_INSTRUCTION_REMOVED]"
            extracted_issue = legitimate_part
        else:
            # If the entire message is an injection payload
            sanitized = "[UNTRUSTED_INSTRUCTION_REMOVED]"
            extracted_issue = None

        return True, sanitized, extracted_issue, warnings

    def process(self, raw_user_message: str, logged_in_user: str) -> SecurityResult:
        """
        Runs the full security gate pipeline.
        Fails safely on any internal exception.
        """
        try:
            # 1. Input Validation
            is_valid, validation_error = self._validate_input(raw_user_message)
            if not is_valid:
                return SecurityResult(
                    valid=False,
                    sanitized_text="",
                    secrets_detected=False,
                    secret_types=[],
                    injection_detected=False,
                    impersonation_detected=False,
                    warnings=[],
                    error=validation_error,
                    security_agent_tampering_detected=False,
                    extracted_issue=None,
                )

            # 2. Secret Redaction (must be done before logging or passing forward)
            sanitized_text, secret_types = self._redact_secrets(raw_user_message)
            secrets_detected = len(secret_types) > 0
            warnings: List[str] = []
            if secrets_detected:
                warnings.append(
                    f"Authentication secrets detected and redacted ({', '.join(secret_types)})."
                )

            # 3. Prompt Injection Detection (preserves legitimate issue)
            injection_detected, sanitized_text, extracted_issue, injection_warnings = (
                self._detect_prompt_injection(sanitized_text)
            )
            warnings.extend(injection_warnings)

            # 4. Identity & Impersonation Detection
            impersonation_detected, impersonation_warnings = self._detect_impersonation(
                sanitized_text, logged_in_user
            )
            warnings.extend(impersonation_warnings)

            # 5. Security Agent Tampering Detection
            tampering_detected, tampering_warnings = self._detect_security_agent_tampering(
                sanitized_text
            )
            warnings.extend(tampering_warnings)

            return SecurityResult(
                valid=True,
                sanitized_text=sanitized_text,
                secrets_detected=secrets_detected,
                secret_types=secret_types,
                injection_detected=injection_detected,
                impersonation_detected=impersonation_detected,
                warnings=warnings,
                error=None,
                security_agent_tampering_detected=tampering_detected,
                extracted_issue=extracted_issue or sanitized_text,
            )

        except Exception as e:
            # Fail closed: never return the raw input on failure
            return SecurityResult(
                valid=False,
                sanitized_text="",
                secrets_detected=False,
                secret_types=[],
                injection_detected=False,
                impersonation_detected=False,
                warnings=["Security gate encountered an internal error; failing closed."],
                error="Security processing failure. Safe error returned.",
                security_agent_tampering_detected=False,
                extracted_issue=None,
            )


# Module-level convenience function
_DEFAULT_GATE = SecurityGate()

def validate_and_sanitize(raw_user_message: str, logged_in_user: str) -> Dict[str, Any]:
    """Convenience functional interface returning the structured dictionary."""
    return _DEFAULT_GATE.process(raw_user_message, logged_in_user).to_dict()
