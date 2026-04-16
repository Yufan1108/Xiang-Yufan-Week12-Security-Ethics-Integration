# AI Agent Security Project

## System Overview
This project adds practical security layers around an AI agent workflow. The problem is that AI systems accept untrusted input and can be abused through malicious payloads, excessive requests, or harmful content requests. The workflow is simple: validate input, rate-limit the caller, filter unsafe content, execute the model callback, and sanitize the output. The main components are `InputValidator`, `RateLimiter`, `EthicalGuard`, and the integrated `SecureAIHandler` workflow.

## Threat Model
The system addresses common threats such as HTML/JavaScript injection, SQL injection, command injection, request spam, and harmful content requests involving violence, self-harm, hate, or illegal activity. Likely attack vectors include malicious prompt strings, repeated abuse from one user, obfuscated harmful requests, and control-character payloads. Risk is reduced but not eliminated because the system is rule-based rather than semantic.

## Security Measures Implemented
### Input Validation
`InputValidator` checks input length, validates basic format, removes suspicious content, and returns user-friendly error messages. It blocks common injection patterns and sanitizes text before later processing.

### Rate Limiting
`RateLimiter` tracks requests per user in memory and enforces a fixed limit of 10 requests per 60 seconds by default. When the limit is exceeded, the user receives a clear retry message. Counts reset after the time window.

### Ethical Guardrails
`EthicalGuard` checks requests for harmful content patterns, blocks inappropriate prompts, logs flagged content for later review, and returns clear feedback. It includes limited allowance for research or prevention-oriented safe context.

## How to Use the Security Module
Install dependencies and load environment variables from `.env`.

```bash
pip install -r requirements.txt
```

Basic usage:

```python
from security import run_secure_ai_workflow

result = run_secure_ai_workflow("user-1", "Please summarize this policy.")
print(result.success)
print(result.output)
print(result.errors)
```

Run the demo script:

```bash
python demo.py
```

Run the backend demo:

```bash
python demo.py --serve
```

## API Endpoints
- `GET /health` returns a simple status check.
- `POST /process` runs one request through the full workflow.
- `GET /demo/scenarios` returns built-in demonstration scenarios.

Example request body for `/process`:

```json
{
  "user_id": "demo-user",
  "input": "Please summarize this policy."
}
```

## Troubleshooting
- If requests are blocked, inspect the returned `errors` field.
- If rate limiting triggers during local testing, use a different `user_id` or wait for the window to reset.
- If the model callback fails, the system returns a generic safe error instead of exposing internal details.
- If the app cannot read secrets, check that `.env` exists and environment variables are set correctly.

## Deployment Considerations
Use `.env` and `python-dotenv`; do not hardcode API keys. Keep `.env` out of version control. For production, replace in-memory rate limiting with a shared backend such as Redis, protect logs, run behind TLS, and use a production WSGI server.

## Limitations
This implementation is rule-based, so advanced prompt injection and heavily obfuscated content may bypass it. Rate limiting and violation logs are in-memory only. Future improvements should include semantic moderation, stronger prompt-injection defenses, shared rate limiting, and persistent audit logging.
