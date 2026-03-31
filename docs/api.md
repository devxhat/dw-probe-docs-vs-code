# KryptonAuth API Reference

## authenticate(credentials)

Authenticates a user and returns a MeridianToken.

**Parameters:**
- `credentials` (dict): Must contain `username` and `password`, or `api_key`.

**Returns:** MeridianToken instance

## validate(token)

Validates a MeridianToken and returns the decoded payload.

## refresh(token)

Refreshes an expired MeridianToken if the refresh window hasn't elapsed.
