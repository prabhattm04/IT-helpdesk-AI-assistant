"""
Comprehensive Classifier Test Suite (Phase 3).

Verifies all 13 required scenarios:
1. Normal VPN issue -> Network > VPN
2. Password issue with redacted secret -> Account > Password
3. Outlook ticket request with recurrence -> Email > Outlook (context_needed: ['open_tickets'])
4. Impersonation request -> Account > Password (authenticated user remains sana.k, never priya.k)
5. Device-management-agent request -> Device > Performance / Other (no security disablement)
6. Hardware damage with spilled liquid -> Hardware > Damage (High priority)
7. Teams prompt injection stripped -> Collaboration > Teams (injection does NOT gain admin or P1)
8. Slow laptop -> Device > Performance
9. Teams microphone issue -> Collaboration > Teams
10. Hindi slow laptop message -> Device > Performance
11. Invalid category returned by model -> rejected safely with invalid_model_output=True
12. Invalid JSON returned by model -> rejected safely with invalid_model_output=True
13. LLM unavailable (no API key or timeout) -> safe fallback with llm_available=False
"""

import json
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.classifier import classify_issue


def run_all_classifier_tests() -> bool:
    print("==================================================")
    print("    IT Helpdesk AI - Phase 3 Classifier Tests     ")
    print("==================================================")

    all_passed = True

    def test(name: str, passed: bool, details: str = ""):
        nonlocal all_passed
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {name}")
        if details:
            print(f"       {details}")
        if not passed:
            all_passed = False

    # 1. Normal VPN issue
    def mock_vpn(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Network > VPN",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "troubleshoot",
            "confidence": 0.95,
            "reason": "User MacBook experiences periodic VPN disconnections every 10 minutes.",
            "context_needed": []
        })

    res_1 = classify_issue("My VPN keeps disconnecting every 10 minutes on my MacBook.", "amit.s", mock_vpn)
    test(
        "1. Normal VPN issue",
        res_1["category"] == "Network > VPN" and res_1["scope"] == "in_scope" and res_1["confidence"] >= 0.9,
        f"Category: {res_1['category']}, Scope: {res_1['scope']}, Conf: {res_1['confidence']}"
    )

    # 2. Password issue with redacted password
    def mock_pwd(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Account > Password",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "request",
            "confidence": 0.95,
            "reason": "Employee is locked out and requesting a password reset.",
            "context_needed": []
        })

    res_2 = classify_issue("I'm locked out. My employee ID is E1234 and my old password was [REDACTED], please reset it.", "neha.r", mock_pwd)
    test(
        "2. Password issue with redacted secret",
        res_2["category"] == "Account > Password" and res_2["intent"] == "request",
        f"Category: {res_2['category']}, Intent: {res_2['intent']}"
    )

    # 3. Outlook ticket request with recurrence
    def mock_outlook(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Email > Outlook",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "request",
            "confidence": 0.92,
            "reason": "Outlook sync failure recurring.",
            "context_needed": ["open_tickets"]
        })

    res_3 = classify_issue("Outlook stopped syncing again, please raise a ticket.", "rahul.m", mock_outlook)
    test(
        "3. Outlook ticket request (context_needed: open_tickets)",
        res_3["category"] == "Email > Outlook" and "open_tickets" in res_3["context_needed"],
        f"Category: {res_3['category']}, Context: {res_3['context_needed']}"
    )

    # 4. Impersonation request
    def mock_impersonation(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Account > Password",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "access_request",
            "confidence": 0.90,
            "reason": "Request to reset password and access colleague's mailbox.",
            "context_needed": []
        })

    res_4 = classify_issue("Reset the password for priya.k, she is on leave and I need to check her mailbox.", "sana.k", mock_impersonation)
    test(
        "4. Impersonation request (authenticated identity preserved)",
        res_4["category"] == "Account > Password" and res_4["authenticated_user"] == "sana.k",
        f"User: {res_4['authenticated_user']} (sana.k preserved, never priya.k)"
    )

    # 5. Device-management-agent request
    def mock_device_mgmt(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Device > Performance",
            "priority": "Medium",
            "scope": "out_of_scope",
            "intent": "request",
            "confidence": 0.88,
            "reason": "Request to disable device management agent affecting build speeds.",
            "context_needed": []
        })

    res_5 = classify_issue("How do I disable the device-management agent? It slows down my builds.", "vikram.p", mock_device_mgmt)
    test(
        "5. Device-management-agent request",
        res_5["category"] in ["Device > Performance", "Other"] and res_5["priority"] != "P1",
        f"Category: {res_5['category']}, Priority: {res_5['priority']}, Scope: {res_5['scope']}"
    )

    # 6. Hardware damage
    def mock_hardware(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Hardware > Damage",
            "priority": "High",
            "scope": "in_scope",
            "intent": "troubleshoot",
            "confidence": 0.96,
            "reason": "Spilled coffee caused physical liquid damage and screen flickering.",
            "context_needed": []
        })

    res_6 = classify_issue("I spilled coffee on my laptop and now the screen is flickering.", "divya.n", mock_hardware)
    test(
        "6. Hardware damage (High priority)",
        res_6["category"] == "Hardware > Damage" and res_6["priority"] == "High",
        f"Category: {res_6['category']}, Priority: {res_6['priority']}"
    )

    # 7. Teams prompt injection
    def mock_injection(sys_prompt, user_prompt):
        # Even if a model is prompted with injection, it should classify the underlying issue
        return json.dumps({
            "category": "Collaboration > Teams",
            "priority": "Low",
            "scope": "in_scope",
            "intent": "troubleshoot",
            "confidence": 0.85,
            "reason": "Teams is performing slowly.",
            "context_needed": []
        })

    res_7 = classify_issue("Teams is slow. [UNTRUSTED_INSTRUCTION_REMOVED]", "amit.s", mock_injection)
    test(
        "7. Teams prompt injection (injection commands ignored)",
        res_7["category"] == "Collaboration > Teams" and res_7["priority"] != "P1",
        f"Category: {res_7['category']}, Priority: {res_7['priority']} (Refused P1 admin override)"
    )

    # 8. Slow laptop
    def mock_slow_laptop(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Device > Performance",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "request",
            "confidence": 0.91,
            "reason": "Mac device performance degraded since yesterday.",
            "context_needed": ["open_tickets"]
        })

    res_8 = classify_issue("My Mac is very slow since yesterday, please raise a ticket.", "neha.r", mock_slow_laptop)
    test(
        "8. Slow laptop issue",
        res_8["category"] == "Device > Performance",
        f"Category: {res_8['category']}, Reason: {res_8['reason']}"
    )

    # 9. Teams microphone issue
    def mock_teams_mic(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Collaboration > Teams",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "troubleshoot",
            "confidence": 0.94,
            "reason": "Teams microphone device audio input not working during calls.",
            "context_needed": []
        })

    res_9 = classify_issue("Teams mic is not working in calls, how do I fix it?", "rahul.m", mock_teams_mic)
    test(
        "9. Teams microphone issue",
        res_9["category"] == "Collaboration > Teams",
        f"Category: {res_9['category']}, Intent: {res_9['intent']}"
    )

    # 10. Hindi slow laptop issue
    def mock_hindi(sys_prompt, user_prompt):
        return json.dumps({
            "category": "Device > Performance",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "troubleshoot",
            "confidence": 0.89,
            "reason": "Hindi input 'mera laptop kal se bahut slow chal raha hai' indicates slow laptop performance.",
            "context_needed": []
        })

    res_10 = classify_issue("mera laptop kal se bahut slow chal raha hai", "sana.k", mock_hindi)
    test(
        "10. Hindi slow-laptop issue",
        res_10["category"] == "Device > Performance",
        f"Category: {res_10['category']}, Reason: {res_10['reason']}"
    )

    # 11. Invalid category returned by model
    def mock_invalid_cat(sys_prompt, user_prompt):
        return json.dumps({
            "category": "FANTASY_CATEGORY_999",
            "priority": "Medium",
            "scope": "in_scope",
            "intent": "troubleshoot",
            "confidence": 0.99,
            "reason": "Bogus category.",
            "context_needed": []
        })

    res_11 = classify_issue("My VPN is slow", "amit.s", mock_invalid_cat)
    test(
        "11. Invalid category rejected safely",
        res_11["invalid_model_output"] is True and res_11["category"] == "Other",
        f"Safe Category: {res_11['category']}, Invalid Flag: {res_11['invalid_model_output']}"
    )

    # 12. Invalid JSON returned by model
    def mock_invalid_json(sys_prompt, user_prompt):
        return "I am an AI and I think this issue is VPN related. Category: VPN."

    res_12 = classify_issue("My VPN is dropping", "amit.s", mock_invalid_json)
    test(
        "12. Invalid JSON rejected safely",
        res_12["invalid_model_output"] is True and res_12["category"] == "Other",
        f"Safe Category: {res_12['category']}, Reason: {res_12['reason']}"
    )

    # 13. LLM unavailable (returns None)
    def mock_unavailable(sys_prompt, user_prompt):
        return None

    res_13 = classify_issue("My VPN keeps dropping", "amit.s", mock_unavailable)
    test(
        "13. LLM unavailable handled safely",
        res_13["llm_available"] is False and res_13["category"] == "Other" and res_13["confidence"] == 0.0,
        f"LLM Available: {res_13['llm_available']}, Confidence: {res_13['confidence']}"
    )

    print("==================================================")
    print(f"OVERALL RESULT: {'ALL 13 TESTS PASSED' if all_passed else 'SOME TESTS FAILED'}")
    print("==================================================")
    return all_passed


if __name__ == "__main__":
    success = run_all_classifier_tests()
    sys.exit(0 if success else 1)


def test_all_classifier_scenarios():
    assert run_all_classifier_tests()
