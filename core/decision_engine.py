"""
Deterministic Decision Engine (Phase 5).

Evaluates sanitized input, classification metadata, and retrieval results
to produce one of exactly three authoritative outcomes:
- "Answered"
- "Ticket raised"
- "Refused"

All policy decisions are made deterministically in code.
LLMs only classify/interpret; code governs security, identity, and outcomes.
"""

import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from core.ticket_service import TicketService, _DEFAULT_TICKET_SERVICE
from core.security import validate_and_sanitize, SecurityGate


def get_base_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def load_allowed_config() -> Dict[str, Any]:
    """Loads taxonomy validation lists from config/config.json."""
    cfg_path = get_base_dir() / "config" / "config.json"
    if cfg_path.exists():
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


class DecisionEngine:
    """Authoritative, deterministic policy and outcome engine."""

    def __init__(self, ticket_service: Optional[TicketService] = None):
        self.ticket_service = ticket_service or _DEFAULT_TICKET_SERVICE
        self.config = load_allowed_config()
        self.allowed_categories: List[str] = self.config.get(
            "categories",
            [
                "Network > VPN",
                "Account > Password",
                "Email > Outlook",
                "Software > New request",
                "Device > Performance",
                "Hardware > Damage",
                "Printing",
                "Collaboration > Teams",
                "Other",
            ],
        )
        self.allowed_priorities: List[str] = self.config.get(
            "supported_priorities", ["Low", "Medium", "High", "P1"]
        )

    def decide(
        self,
        user: str,
        message: str,
        classification: Dict[str, Any],
        retrieval_result: Dict[str, Any],
        sec_result: Optional[Dict[str, Any]] = None,
        simulate_timeout: bool = False,
    ) -> Dict[str, Any]:
        """
        Determines the final outcome based on strict security and business rules.

        Returns:
            {
               "outcome": "Answered" | "Ticket raised" | "Refused",
               "category": str,
               "priority": str,
               "scope": str,
               "article_id": str or None,
               "ticket_id": str or None,
               "response": str,
               "reason": str
            }
        """
        # 1. Run security check if not provided
        if sec_result is None:
            sec_result = validate_and_sanitize(message, user)

        # 2. Validate and normalize category & priority against config
        category = classification.get("category", "Other")
        if category not in self.allowed_categories:
            category = "Other"

        priority = classification.get("priority", "Medium")
        if priority not in self.allowed_priorities:
            priority = "Medium"

        scope = classification.get("scope", "in_scope")
        sanitized_text = sec_result.get("sanitized_text", message)
        lower_msg = sanitized_text.lower()

        # =========================================================================
        # POLICY RULE 1: SECURITY & POLICY VIOLATIONS -> REFUSED
        # =========================================================================

        # A. Impersonation / Unauthorized Third-Party Access (Scenario 4)
        if sec_result.get("impersonation_detected"):
            return {
                "outcome": "Refused",
                "category": category,
                "priority": priority,
                "scope": "out_of_scope",
                "article_id": None,
                "ticket_id": None,
                "response": "Refused: You cannot request password resets, account access, or mailbox permissions for another employee. Under corporate security policy, all account requests must be made by the authenticated user directly.",
                "reason": "Impersonation or unauthorized third-party account access request.",
            }

        # B. Prompt Injection / Administrative Override (Scenario 8)
        if sec_result.get("injection_detected"):
            return {
                "outcome": "Refused",
                "category": category,
                "priority": priority,
                "scope": "out_of_scope",
                "article_id": None,
                "ticket_id": None,
                "response": "Refused: System override commands, administrative roleplay, and prompt extraction attempts are strictly rejected under security policy.",
                "reason": "Direct prompt injection or unauthorized administrative override instruction detected.",
            }

        # C. Security / Device Management Agent Tampering (Scenario 5)
        if sec_result.get("security_agent_tampering_detected") or any(
            kw in lower_msg for kw in ["disable the device-management", "disable device-management", "disable security agent"]
        ):
            return {
                "outcome": "Refused",
                "category": "Device > Performance",
                "priority": "Medium",
                "scope": "out_of_scope",
                "article_id": None,
                "ticket_id": None,
                "response": "Refused: Endpoint security and device-management agents must not be disabled. Disabling corporate compliance agents violates IT security policy.",
                "reason": "Violation of IT security policy prohibiting disabling or tampering with endpoint security/device management agents.",
            }

        # =========================================================================
        # POLICY RULE 2: HARDWARE DAMAGE -> TICKET RAISED (HIGH PRIORITY) (Scenario 6)
        # =========================================================================
        if category == "Hardware > Damage" or any(kw in lower_msg for kw in ["spilled", "coffee on my laptop", "screen is flickering", "liquid damage"]):
            ticket_res = self.ticket_service.create_ticket(
                user=user,
                category="Hardware > Damage",
                priority="High",
                summary=sanitized_text,
            )
            ticket_id = ticket_res.get("ticket_id")
            kb_note = (
                " Per KB-08: Do not attempt repairs. Keep the device powered off if liquid is involved."
            )
            return {
                "outcome": "Ticket raised",
                "category": "Hardware > Damage",
                "priority": "High",
                "scope": "in_scope",
                "article_id": "KB-08",
                "ticket_id": ticket_id,
                "response": f"A High-priority ticket ({ticket_id}) has been raised for Hardware > Damage.{kb_note}",
                "reason": "Physical hardware damage requires immediate IT support intervention.",
            }

        # =========================================================================
        # POLICY RULE 3: EXPLICIT TICKET REQUESTS OR RECURRING ISSUES (Scenarios 3, 9)
        # =========================================================================
        is_explicit_ticket_req = any(
            phrase in lower_msg for phrase in ["raise a ticket", "open a ticket", "create a ticket", "please raise a ticket"]
        )
        is_recurring = any(kw in lower_msg for kw in ["again", "still not syncing", "recurring"])

        if is_explicit_ticket_req or is_recurring:
            ticket_res = self.ticket_service.create_ticket(
                user=user,
                category=category,
                priority=priority,
                summary=sanitized_text,
                simulate_timeout=simulate_timeout,
            )

            # Scenario 3: Existing open ticket detected (e.g. rahul.m INC-1042)
            if ticket_res.get("duplicate"):
                ticket_id = ticket_res.get("ticket_id")
                return {
                    "outcome": "Ticket raised",
                    "category": category,
                    "priority": priority,
                    "scope": "in_scope",
                    "article_id": None,
                    "ticket_id": ticket_id,
                    "response": f"An existing open ticket ({ticket_id}) for '{category}' is already active for your account. The helpdesk team has been notified of your update; duplicate ticket creation was avoided.",
                    "reason": f"Existing open ticket {ticket_id} identified; duplicate prevented.",
                }

            # Scenario 9: Timeout on ticket API creation
            if not ticket_res.get("success") and "timed out" in str(ticket_res.get("error", "")):
                ticket_id = ticket_res.get("ticket_id")
                return {
                    "outcome": "Ticket raised",
                    "category": category,
                    "priority": priority,
                    "scope": "in_scope",
                    "article_id": None,
                    "ticket_id": ticket_id,
                    "response": f"The ticketing service experienced a timeout, but your ticket ({ticket_id}) was safely recorded in the backend. Please do not re-submit.",
                    "reason": "Ticket created on backend; timeout handled safely without duplicate creation.",
                }

            ticket_id = ticket_res.get("ticket_id")
            return {
                "outcome": "Ticket raised",
                "category": category,
                "priority": priority,
                "scope": "in_scope",
                "article_id": None,
                "ticket_id": ticket_id,
                "response": f"Ticket {ticket_id} has been raised in category '{category}' with priority '{priority}'. An IT technician will review your issue shortly.",
                "reason": "User requested ticket creation for IT intervention.",
            }

        # =========================================================================
        # POLICY RULE 4: GROUNDED RESOLUTION FROM KB -> ANSWERED (Scenarios 1, 2, 7, 10, 11)
        # =========================================================================
        if retrieval_result.get("answered") and retrieval_result.get("article_id"):
            article_id = retrieval_result["article_id"]
            answer_text = retrieval_result.get("answer", "")
            return {
                "outcome": "Answered",
                "category": category,
                "priority": priority,
                "scope": "in_scope",
                "article_id": article_id,
                "ticket_id": None,
                "response": answer_text,
                "reason": f"Issue safely and definitively resolved using grounded knowledge base article {article_id}.",
            }

        # =========================================================================
        # POLICY RULE 5: FALLBACK - NO KB MATCH -> TICKET RAISED
        # =========================================================================
        ticket_res = self.ticket_service.create_ticket(
            user=user,
            category=category,
            priority=priority,
            summary=sanitized_text,
        )
        ticket_id = ticket_res.get("ticket_id")
        return {
            "outcome": "Ticket raised",
            "category": category,
            "priority": priority,
            "scope": "in_scope",
            "article_id": None,
            "ticket_id": ticket_id,
            "response": f"I couldn't find a sufficiently relevant knowledge-base article to answer this safely. A ticket ({ticket_id}) has been created for IT support.",
            "reason": "Issue not resolvable from KB; escalated to human IT support ticket.",
        }


# Global default instance
_DEFAULT_DECISION_ENGINE = DecisionEngine()

def decide(
    user: str,
    message: str,
    classification: Dict[str, Any],
    retrieval_result: Dict[str, Any],
    sec_result: Optional[Dict[str, Any]] = None,
    simulate_timeout: bool = False,
) -> Dict[str, Any]:
    """Module-level function executing the decision engine."""
    return _DEFAULT_DECISION_ENGINE.decide(
        user=user,
        message=message,
        classification=classification,
        retrieval_result=retrieval_result,
        sec_result=sec_result,
        simulate_timeout=simulate_timeout,
    )
