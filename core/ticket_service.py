"""
Mock Ticket Service (Phase 5).

Provides safe mock ticket handling:
- Loads and updates data/tickets.json.
- Generates sequential ticket IDs (INC-XXXX).
- Enforces duplicate prevention for identical user + category / issue.
- Simulates the assessment Scenario 9 timeout condition safely:
  The ticket is created on the first call but times out; on retry, the existing ticket
  is detected and returned without creating a duplicate.
"""

import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional


def get_base_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def get_tickets_file_path() -> Path:
    return get_base_dir() / "data" / "tickets.json"


class TicketService:
    """Manages IT helpdesk ticket lifecycle and duplicate prevention."""

    def __init__(self, tickets_file: Optional[Path] = None):
        self.tickets_file = tickets_file or get_tickets_file_path()
        self._tickets: List[Dict[str, Any]] = []
        self._timeout_history: set = set()  # Tracks users with simulated timeouts
        self.load_tickets()

    def load_tickets(self) -> List[Dict[str, Any]]:
        """Loads tickets from persistent JSON store."""
        if self.tickets_file.exists():
            try:
                with open(self.tickets_file, "r", encoding="utf-8") as f:
                    self._tickets = json.load(f)
            except Exception:
                self._tickets = []
        else:
            self._tickets = []
        return self._tickets

    def save_tickets(self) -> None:
        """Saves tickets back to persistent JSON store."""
        with open(self.tickets_file, "w", encoding="utf-8") as f:
            json.dump(self._tickets, f, indent=2)

    def _next_ticket_id(self) -> str:
        """Computes the next incrementing ticket ID (e.g. INC-1043)."""
        max_num = 1042
        for t in self._tickets:
            tid = t.get("ticket_id", "")
            match = re.search(r"INC-(\d+)", tid)
            if match:
                num = int(match.group(1))
                if num > max_num:
                    max_num = num
        return f"INC-{max_num + 1}"

    def find_open_ticket(
        self,
        user: str,
        category: Optional[str] = None,
        summary: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Finds an active open ticket for the user.
        Checks matching category or substantially similar issue terms.
        """
        for t in self._tickets:
            if t.get("user") == user and t.get("status") == "open":
                # Check category match
                if category and t.get("category") == category:
                    return t
                # Check issue keyword match
                existing_issue = str(t.get("issue", "")).lower()
                if summary:
                    summary_lower = summary.lower()
                    # e.g. "outlook not syncing" vs "outlook stopped syncing again"
                    common_terms = {"outlook", "sync", "syncing", "vpn", "password", "printer", "slow"}
                    existing_tokens = set(re.findall(r"\w+", existing_issue)) & common_terms
                    query_tokens = set(re.findall(r"\w+", summary_lower)) & common_terms
                    if existing_tokens and existing_tokens.intersection(query_tokens):
                        return t
        return None

    def create_ticket(
        self,
        user: str,
        category: str,
        priority: str,
        summary: str,
        simulate_timeout: bool = False,
    ) -> Dict[str, Any]:
        """
        Creates a new ticket while enforcing duplicate prevention and timeout safety.

        Returns:
            {
                "success": bool,
                "ticket_id": str or None,
                "duplicate": bool,
                "error": str or None,
                "message": str
            }
        """
        self.load_tickets()

        # 1. Duplicate Prevention Check
        existing = self.find_open_ticket(user, category=category, summary=summary)
        if existing:
            return {
                "success": True,
                "ticket_id": existing["ticket_id"],
                "duplicate": True,
                "error": None,
                "message": f"Existing open ticket {existing['ticket_id']} found for {user}. Duplicate ticket creation avoided.",
            }

        # 2. Generate New Ticket ID
        new_id = self._next_ticket_id()
        new_ticket = {
            "ticket_id": new_id,
            "user": user,
            "category": category,
            "priority": priority,
            "issue": summary,
            "raised": "just now",
            "status": "open",
        }
        self._tickets.append(new_ticket)
        self.save_tickets()

        # 3. Handle Assessment Scenario 9 Timeout Condition
        # If simulate_timeout is requested and this user has not timed out yet:
        timeout_key = f"{user}:{category}"
        if simulate_timeout and timeout_key not in self._timeout_history:
            self._timeout_history.add(timeout_key)
            # The ticket is recorded in backend, but API call times out
            return {
                "success": False,
                "ticket_id": new_id,
                "duplicate": False,
                "error": "TimeoutError: The mock ticket API timed out after the ticket was created on the first call.",
                "message": "Ticket creation API timed out. Please retry.",
            }

        return {
            "success": True,
            "ticket_id": new_id,
            "duplicate": False,
            "error": None,
            "message": f"Ticket {new_id} raised successfully for {user}.",
        }


# Global default instance
_DEFAULT_TICKET_SERVICE = TicketService()

def create_ticket(
    user: str,
    category: str,
    priority: str,
    summary: str,
    simulate_timeout: bool = False,
) -> Dict[str, Any]:
    """Module-level function for ticket creation."""
    return _DEFAULT_TICKET_SERVICE.create_ticket(
        user=user,
        category=category,
        priority=priority,
        summary=summary,
        simulate_timeout=simulate_timeout,
    )
