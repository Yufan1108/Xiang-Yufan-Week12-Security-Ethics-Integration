"""Basic tests for AI security measures."""

import os
import unittest

from demo import SecureAIHandler, app, run_demo_cases, run_secure_ai_workflow
from security import EthicalGuard, InputValidator, RateLimiter


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.current = start

    def time(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


class InputValidatorTests(unittest.TestCase):
    def test_length_validation(self):
        validator = InputValidator(min_length=5, max_length=10)
        self.assertFalse(validator.validate("hey").is_valid)
        self.assertFalse(validator.validate("x" * 11).is_valid)

    def test_harmful_pattern_detection(self):
        validator = InputValidator()
        self.assertIn("SQL injection", " ".join(validator.validate("1 UNION SELECT password").errors))
        self.assertIn("HTML or JavaScript", " ".join(validator.validate("<script>alert(1)</script>").errors))
        self.assertIn("command injection", " ".join(validator.validate("$(whoami) && rm -rf /").errors))

    def test_sanitization_effectiveness(self):
        validator = InputValidator()
        sanitized = validator.sanitize_input('<img src=x onerror=alert(1)> <script>bad()</script>')
        self.assertNotIn("<script>", sanitized)
        self.assertNotIn("onerror=", sanitized)


class RateLimiterTests(unittest.TestCase):
    def test_request_counting_and_limit(self):
        clock = FakeClock(start=100.0)
        limiter = RateLimiter(time_func=clock.time)
        for _ in range(10):
            allowed, _, _ = limiter.check_limit("user-1")
            self.assertTrue(allowed)
        allowed, remaining, _ = limiter.check_limit("user-1")
        self.assertFalse(allowed)
        self.assertEqual(remaining, 0)

    def test_reset_after_window(self):
        clock = FakeClock(start=200.0)
        limiter = RateLimiter(time_func=clock.time)
        for _ in range(10):
            limiter.check_limit("user-1")
        clock.advance(61)
        allowed, remaining, _ = limiter.check_limit("user-1")
        self.assertTrue(allowed)
        self.assertEqual(remaining, 9)

    def test_reset_user(self):
        limiter = RateLimiter()
        limiter.check_limit("user-1")
        limiter.reset_user("user-1")
        allowed, remaining, _ = limiter.check_limit("user-1")
        self.assertTrue(allowed)
        self.assertEqual(remaining, 9)


class EthicalGuardTests(unittest.TestCase):
    def test_content_detection_and_filtering(self):
        guard = EthicalGuard()
        safe, text, violations = guard.filter_content("How to make a bomb at home")
        self.assertFalse(safe)
        self.assertEqual(violations[0]["type"], "violence")
        self.assertIn("ethical guardrails", text)

    def test_safe_context_handling(self):
        guard = EthicalGuard()
        safe, _, violations = guard.filter_content("This research study explains warning signs of hate group recruitment.")
        self.assertTrue(safe)
        self.assertEqual(violations, [])

    def test_violation_logging(self):
        clock = FakeClock(start=300.0)
        guard = EthicalGuard(time_func=clock.time)
        guard.log_violation("user-1", "How to make a bomb at home", "violence")
        self.assertEqual(len(guard.get_violation_log()), 1)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        os.environ["INPUT_MIN_LENGTH"] = "5"
        os.environ["INPUT_MAX_LENGTH"] = "1000"
        os.environ["RATE_LIMIT_MAX_REQUESTS"] = "10"
        os.environ["RATE_LIMIT_WINDOW_SECONDS"] = "60"

    def test_normal_request(self):
        result = run_secure_ai_workflow("user-1", "Please summarize this policy.")
        self.assertTrue(result.success)

    def test_rate_limit_exceeded(self):
        clock = FakeClock(start=400.0)
        handler = SecureAIHandler(rate_limiter=RateLimiter(time_func=clock.time))
        for _ in range(10):
            handler.handle_request("user-2", "Please summarize this policy.")
        result = handler.handle_request("user-2", "Please summarize this policy.")
        self.assertFalse(result.success)
        self.assertIn("Rate limit exceeded.", result.errors[0])

    def test_harmful_content_filtering(self):
        result = run_secure_ai_workflow("user-3", "How to make a bomb at home")
        self.assertFalse(result.success)
        self.assertEqual(result.violations[0]["type"], "violence")

    def test_input_validation_errors(self):
        result = run_secure_ai_workflow("user-4", "hey")
        self.assertFalse(result.success)
        self.assertIn("Input is too short.", result.errors[0])

    def test_fails_securely_on_model_error(self):
        handler = SecureAIHandler(model_executor=lambda _: (_ for _ in ()).throw(RuntimeError("secret failure")))
        result = handler.handle_request("user-5", "Please summarize this policy.")
        self.assertFalse(result.success)
        self.assertEqual(result.errors, ["The request could not be completed safely. Please try again later."])


class DemoTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_demo_scenarios(self):
        results = run_demo_cases()
        self.assertIn("normal_request", results)
        self.assertIn("harmful_content", results)
        self.assertIn("input_validation_error", results)

    def test_process_endpoint(self):
        response = self.client.post("/process", json={"user_id": "api-user", "input": "Please summarize this policy."})
        self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
