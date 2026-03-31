# KryptonAuth Overview

KryptonAuth provides token-based authentication for Python web applications.

The core component is the MeridianToken format, which extends standard JWT with additional metadata fields for audit trails and session tracking.

## Architecture

- Token Engine: creates and validates tokens
- Key Store: manages cryptographic keys
- Middleware: integrates with ASGI/WSGI frameworks

## Supported Flows

1. Password-based authentication
2. API key authentication
3. Token refresh
