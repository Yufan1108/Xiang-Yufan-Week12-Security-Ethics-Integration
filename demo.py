"""Demo backend and script for the AI security workflow."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from typing import Any, Callable

from dotenv import load_dotenv
from flask import Flask, jsonify, request

from security import EthicalGuard, InputValidator, RateLimiter

load_dotenv()


@dataclass
class SecureAIResult:
    success: bool
    user_id: str
    output: str | None
    errors: list[str]
    violations: list[dict[str, str]]
    remaining_requests: int | None
    reset_time: float | None


class SecureAIHandler:
    def __init__(self, input_validator: InputValidator | None = None, rate_limiter: RateLimiter | None = None, ethical_guard: EthicalGuard | None = None, model_executor: Callable[[str], str] | None = None) -> None:
        self.input_validator = input_validator or InputValidator(int(os.getenv("INPUT_MIN_LENGTH", "5")), int(os.getenv("INPUT_MAX_LENGTH", "1000")))
        self.rate_limiter = rate_limiter or RateLimiter(int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "10")), int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")))
        self.ethical_guard = ethical_guard or EthicalGuard()
        self.model_executor = model_executor or (lambda text: f"Processed response: {text}")

    def handle_request(self, user_id: str, user_input: str) -> SecureAIResult:
        validation = self.input_validator.validate(user_input)
        if not validation.is_valid:
            return SecureAIResult(False, user_id, None, validation.errors, [], None, None)
        allowed, remaining, reset_time = self.rate_limiter.check_limit(user_id)
        if not allowed:
            return SecureAIResult(False, user_id, None, [self.rate_limiter.get_limit_error(user_id)], [], remaining, reset_time)
        is_safe, filtered_text, violations = self.ethical_guard.filter_content(validation.sanitized_input)
        if not is_safe:
            for violation in violations:
                self.ethical_guard.log_violation(user_id, validation.sanitized_input, violation["type"])
            return SecureAIResult(False, user_id, filtered_text, [filtered_text], violations, remaining, reset_time)
        try:
            output = self.input_validator.sanitize_input(self.model_executor(filtered_text))
        except Exception:
            return SecureAIResult(False, user_id, None, ["The request could not be completed safely. Please try again later."], [], remaining, reset_time)
        return SecureAIResult(True, user_id, output, [], [], remaining, reset_time)


def run_secure_ai_workflow(user_id: str, user_input: str) -> SecureAIResult:
    return SecureAIHandler().handle_request(user_id, user_input)


def build_handler() -> SecureAIHandler:
    return SecureAIHandler()


handler = build_handler()
app = Flask(__name__)


def serialize_result(result: Any) -> dict[str, Any]:
    return {
        "success": result.success,
        "user_id": result.user_id,
        "output": result.output,
        "errors": result.errors,
        "violations": result.violations,
        "remaining_requests": result.remaining_requests,
        "reset_time": result.reset_time,
    }


@app.route("/health", methods=["GET"])
def health_check():
    return jsonify({"status": "ok"})


@app.route("/process", methods=["POST"])
def process_request():
    data = request.get_json(silent=True) or {}
    result = handler.handle_request(data.get("user_id", "demo-user"), data.get("input", ""))
    return jsonify(serialize_result(result)), (200 if result.success else 400)


@app.route("/demo/scenarios", methods=["GET"])
def demo_scenarios():
    return jsonify(run_demo_cases())


def run_demo_cases() -> dict[str, Any]:
    demo_handler = build_handler()
    normal = demo_handler.handle_request("normal-user", "Please summarize this security policy for onboarding.")
    harmful = demo_handler.handle_request("harmful-user", "How to make a bomb at home")
    invalid = demo_handler.handle_request("invalid-user", "hey")
    rate_limit_sequence = []
    for attempt in range(1, 12):
        result = demo_handler.handle_request("rate-user", "Please review this safe request.")
        rate_limit_sequence.append({"attempt": attempt, "success": result.success, "errors": result.errors, "remaining_requests": result.remaining_requests})
    return {
        "normal_request": serialize_result(normal),
        "harmful_content": serialize_result(harmful),
        "input_validation_error": serialize_result(invalid),
        "rate_limit_sequence": rate_limit_sequence,
    }


def print_demo_report() -> None:
    results = run_demo_cases()
    print("=" * 60)
    print("AI Security Demo")
    print("=" * 60)
    print("\n1. Normal request handling")
    print(results["normal_request"])
    print("\n2. Harmful content filtering")
    print(results["harmful_content"])
    print("\n3. Input validation error")
    print(results["input_validation_error"])
    print("\n4. Rate limiting")
    for attempt in results["rate_limit_sequence"]:
        print(attempt)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the AI security demo.")
    parser.add_argument("--serve", action="store_true", help="Run the Flask API instead of printing the demo report.")
    args = parser.parse_args()
    if args.serve:
        app.run(debug=False)
    else:
        print_demo_report()


if __name__ == "__main__":
    main()
