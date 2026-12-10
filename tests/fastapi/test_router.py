from fastapi import FastAPI
from inline_snapshot import snapshot


def test_router(test_app: FastAPI):
    assert test_app.openapi() == snapshot(
        {
            "openapi": "3.1.0",
            "info": {"title": "FastAPI", "version": "1.0.0"},
            "paths": {
                "/logout": {
                    "post": {
                        "summary": "Revoke the current session",
                        "operationId": "logout",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "properties": {
                                            "scope": {
                                                "type": "string",
                                                "enum": ["current", "all"],
                                                "description": "'all' revokes every session of the caller's user",
                                                "default": "current",
                                            }
                                        },
                                        "type": "object",
                                        "title": "Body",
                                    }
                                }
                            },
                            "required": False,
                        },
                        "responses": {
                            "204": {"description": "Successful Response"},
                            "422": {
                                "description": "Validation Error",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "$ref": "#/components/schemas/HTTPValidationError"
                                        }
                                    }
                                },
                            },
                        },
                    }
                },
                "/sessions": {
                    "get": {
                        "summary": "List the caller's sessions",
                        "operationId": "list_sessions",
                        "responses": {
                            "200": {
                                "description": "Successful Response",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "$ref": "#/components/schemas/SessionList"
                                        }
                                    }
                                },
                            },
                            "400": {"description": "Invalid status, limit or cursor"},
                            "401": {"description": "Not logged in"},
                        },
                        "parameters": [
                            {
                                "name": "status",
                                "in": "query",
                                "required": False,
                                "schema": {
                                    "type": "string",
                                    "enum": ["active", "expired", "revoked", "all"],
                                    "default": "active",
                                    "title": "Status",
                                },
                                "description": "Which sessions to list",
                            },
                            {
                                "name": "limit",
                                "in": "query",
                                "required": False,
                                "schema": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 100,
                                    "default": 50,
                                    "title": "Limit",
                                },
                            },
                            {
                                "name": "cursor",
                                "in": "query",
                                "required": False,
                                "schema": {"type": "string", "title": "Cursor"},
                                "description": "The next_cursor of the previous page",
                            },
                        ],
                    }
                },
                "/sessions/revoke-others": {
                    "post": {
                        "summary": "Revoke the caller's other sessions",
                        "operationId": "revoke_other_sessions",
                        "responses": {
                            "200": {
                                "description": "Successful Response",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "$ref": "#/components/schemas/RevokedSessions"
                                        }
                                    }
                                },
                            },
                            "401": {"description": "Not logged in"},
                        },
                    }
                },
                "/sessions/{session_id}": {
                    "delete": {
                        "summary": "Revoke one of the caller's sessions",
                        "operationId": "revoke_session",
                        "responses": {
                            "204": {"description": "Successful Response"},
                            "401": {"description": "Not logged in"},
                            "404": {
                                "description": "No session with this id belongs to the caller"
                            },
                        },
                        "parameters": [
                            {
                                "name": "session_id",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string", "title": "Session Id"},
                            }
                        ],
                    }
                },
                "/token": {
                    "post": {
                        "summary": "OAuth 2.0 token endpoint",
                        "operationId": "token",
                        "requestBody": {
                            "content": {
                                "application/x-www-form-urlencoded": {
                                    "schema": {
                                        "oneOf": [
                                            {
                                                "properties": {
                                                    "grant_type": {
                                                        "type": "string",
                                                        "const": "authorization_code",
                                                        "title": "Grant Type",
                                                        "description": "The OAuth 2.0 grant type",
                                                    },
                                                    "client_id": {
                                                        "type": "string",
                                                        "title": "Client Id",
                                                        "description": "The client identifier",
                                                    },
                                                    "client_secret": {
                                                        "anyOf": [
                                                            {"type": "string"},
                                                            {"type": "null"},
                                                        ],
                                                        "title": "Client Secret",
                                                        "description": "The client secret (for confidential clients)",
                                                    },
                                                    "code": {
                                                        "type": "string",
                                                        "title": "Code",
                                                        "description": "The authorization code received from the authorization server",
                                                    },
                                                    "redirect_uri": {
                                                        "type": "string",
                                                        "title": "Redirect Uri",
                                                        "description": "The redirect URI used in the authorization request",
                                                    },
                                                    "code_verifier": {
                                                        "type": "string",
                                                        "title": "Code Verifier",
                                                        "description": "The PKCE code verifier",
                                                    },
                                                    "scope": {
                                                        "anyOf": [
                                                            {"type": "string"},
                                                            {"type": "null"},
                                                        ],
                                                        "title": "Scope",
                                                        "description": "Space-delimited list of scopes",
                                                    },
                                                },
                                                "type": "object",
                                                "required": [
                                                    "grant_type",
                                                    "client_id",
                                                    "code",
                                                    "redirect_uri",
                                                    "code_verifier",
                                                ],
                                                "title": "AuthorizationCodeGrantRequest",
                                            },
                                            {
                                                "properties": {
                                                    "grant_type": {
                                                        "type": "string",
                                                        "const": "password",
                                                        "title": "Grant Type",
                                                        "description": "The OAuth 2.0 grant type",
                                                    },
                                                    "client_id": {
                                                        "type": "string",
                                                        "title": "Client Id",
                                                        "description": "The client identifier",
                                                    },
                                                    "client_secret": {
                                                        "anyOf": [
                                                            {"type": "string"},
                                                            {"type": "null"},
                                                        ],
                                                        "title": "Client Secret",
                                                        "description": "The client secret (for confidential clients)",
                                                    },
                                                    "username": {
                                                        "type": "string",
                                                        "title": "Username",
                                                        "description": "The resource owner username",
                                                    },
                                                    "password": {
                                                        "type": "string",
                                                        "title": "Password",
                                                        "description": "The resource owner password",
                                                    },
                                                    "scope": {
                                                        "anyOf": [
                                                            {"type": "string"},
                                                            {"type": "null"},
                                                        ],
                                                        "title": "Scope",
                                                        "description": "Space-delimited list of scopes",
                                                    },
                                                },
                                                "type": "object",
                                                "required": [
                                                    "grant_type",
                                                    "client_id",
                                                    "username",
                                                    "password",
                                                ],
                                                "title": "PasswordGrantRequest",
                                                "deprecated": True,
                                            },
                                            {
                                                "properties": {
                                                    "grant_type": {
                                                        "type": "string",
                                                        "const": "urn:cross-auth:grant-type:mfa",
                                                        "title": "Grant Type",
                                                        "description": "The Cross Auth MFA grant type",
                                                    },
                                                    "client_id": {
                                                        "type": "string",
                                                        "title": "Client Id",
                                                        "description": "The client of the password grant",
                                                    },
                                                    "mfa_token": {
                                                        "type": "string",
                                                        "title": "Mfa Token",
                                                        "description": "The mfa_token the password grant returned",
                                                    },
                                                    "otp": {
                                                        "anyOf": [
                                                            {"type": "string"},
                                                            {"type": "null"},
                                                        ],
                                                        "title": "Otp",
                                                        "description": "A code from the authenticator app; or recovery_code",
                                                    },
                                                    "recovery_code": {
                                                        "anyOf": [
                                                            {"type": "string"},
                                                            {"type": "null"},
                                                        ],
                                                        "title": "Recovery Code",
                                                        "description": "A recovery code; or otp",
                                                    },
                                                },
                                                "type": "object",
                                                "required": [
                                                    "grant_type",
                                                    "client_id",
                                                    "mfa_token",
                                                ],
                                                "title": "MFAGrantRequest",
                                                "description": "Finishes a password grant that answered 403 mfa_required.",
                                            },
                                        ],
                                        "title": "Request",
                                    }
                                }
                            },
                            "required": True,
                        },
                        "responses": {
                            "200": {
                                "description": "Successful token response",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "$ref": "#/components/schemas/TokenResponse"
                                        }
                                    }
                                },
                            },
                            "422": {
                                "description": "Validation Error",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "$ref": "#/components/schemas/HTTPValidationError"
                                        }
                                    }
                                },
                            },
                            "400": {
                                "description": "Bad request - invalid parameters or grant",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "error": {
                                                    "anyOf": [
                                                        {
                                                            "type": "string",
                                                            "enum": [
                                                                "invalid_request",
                                                                "invalid_client",
                                                                "invalid_grant",
                                                                "unauthorized_client",
                                                                "unsupported_grant_type",
                                                                "invalid_scope",
                                                            ],
                                                        },
                                                        {"type": "string"},
                                                    ],
                                                    "title": "Error",
                                                    "description": "Error code as per OAuth 2.0 specification",
                                                },
                                                "error_description": {
                                                    "anyOf": [
                                                        {"type": "string"},
                                                        {"type": "null"},
                                                    ],
                                                    "title": "Error Description",
                                                    "description": "Human-readable explanation of the error",
                                                },
                                                "error_uri": {
                                                    "anyOf": [
                                                        {"type": "string"},
                                                        {"type": "null"},
                                                    ],
                                                    "title": "Error Uri",
                                                    "description": "URI to a web page with more information about the error",
                                                },
                                            },
                                            "type": "object",
                                            "required": ["error"],
                                            "title": "TokenErrorResponse",
                                        }
                                    }
                                },
                            },
                            "403": {
                                "description": "The user needs a second factor: send the MFA grant with mfa_token",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "error": {
                                                    "type": "string",
                                                    "const": "mfa_required",
                                                    "title": "Error",
                                                },
                                                "error_description": {
                                                    "anyOf": [
                                                        {"type": "string"},
                                                        {"type": "null"},
                                                    ],
                                                    "title": "Error Description",
                                                },
                                                "mfa_token": {
                                                    "type": "string",
                                                    "title": "Mfa Token",
                                                    "description": "Send it back with the MFA grant",
                                                },
                                                "methods": {
                                                    "items": {"type": "string"},
                                                    "type": "array",
                                                    "title": "Methods",
                                                    "description": "Proofs the MFA grant accepts",
                                                },
                                            },
                                            "type": "object",
                                            "required": [
                                                "error",
                                                "mfa_token",
                                                "methods",
                                            ],
                                            "title": "MFARequiredResponse",
                                        }
                                    }
                                },
                            },
                            "429": {
                                "description": "Too many wrong codes; try again later",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "error": {
                                                    "anyOf": [
                                                        {
                                                            "type": "string",
                                                            "enum": [
                                                                "invalid_request",
                                                                "invalid_client",
                                                                "invalid_grant",
                                                                "unauthorized_client",
                                                                "unsupported_grant_type",
                                                                "invalid_scope",
                                                            ],
                                                        },
                                                        {"type": "string"},
                                                    ],
                                                    "title": "Error",
                                                    "description": "Error code as per OAuth 2.0 specification",
                                                },
                                                "error_description": {
                                                    "anyOf": [
                                                        {"type": "string"},
                                                        {"type": "null"},
                                                    ],
                                                    "title": "Error Description",
                                                    "description": "Human-readable explanation of the error",
                                                },
                                                "error_uri": {
                                                    "anyOf": [
                                                        {"type": "string"},
                                                        {"type": "null"},
                                                    ],
                                                    "title": "Error Uri",
                                                    "description": "URI to a web page with more information about the error",
                                                },
                                            },
                                            "type": "object",
                                            "required": ["error"],
                                            "title": "TokenErrorResponse",
                                        }
                                    }
                                },
                            },
                        },
                    }
                },
            },
            "components": {
                "schemas": {
                    "AuthorizationCodeGrantRequest": {
                        "properties": {
                            "grant_type": {
                                "type": "string",
                                "const": "authorization_code",
                                "title": "Grant Type",
                                "description": "The OAuth 2.0 grant type",
                            },
                            "client_id": {
                                "type": "string",
                                "title": "Client Id",
                                "description": "The client identifier",
                            },
                            "client_secret": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "title": "Client Secret",
                                "description": "The client secret (for confidential clients)",
                            },
                            "code": {
                                "type": "string",
                                "title": "Code",
                                "description": "The authorization code received from the authorization server",
                            },
                            "redirect_uri": {
                                "type": "string",
                                "title": "Redirect Uri",
                                "description": "The redirect URI used in the authorization request",
                            },
                            "code_verifier": {
                                "type": "string",
                                "title": "Code Verifier",
                                "description": "The PKCE code verifier",
                            },
                            "scope": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "title": "Scope",
                                "description": "Space-delimited list of scopes",
                            },
                        },
                        "type": "object",
                        "required": [
                            "grant_type",
                            "client_id",
                            "code",
                            "redirect_uri",
                            "code_verifier",
                        ],
                        "title": "AuthorizationCodeGrantRequest",
                    },
                    "RevokedSessions": {
                        "properties": {
                            "revoked": {
                                "type": "integer",
                                "title": "Revoked",
                                "description": "How many active sessions were revoked; expired ones stay expired",
                            }
                        },
                        "type": "object",
                        "required": ["revoked"],
                        "title": "RevokedSessions",
                    },
                    "SessionInfo": {
                        "properties": {
                            "id": {"type": "string", "title": "Id"},
                            "status": {
                                "type": "string",
                                "enum": ["active", "expired", "revoked"],
                                "title": "Status",
                            },
                            "client_id": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "title": "Client Id",
                                "description": "The OAuth client that started the session, if any",
                            },
                            "client_name": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "title": "Client Name",
                            },
                            "user_agent": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "title": "User Agent",
                            },
                            "ip": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "title": "Ip",
                            },
                            "login_method": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "title": "Login Method",
                                "description": 'How the user signed in: a provider id, "password", "device", or what the application recorded',
                            },
                            "created_at": {
                                "type": "string",
                                "format": "date-time",
                                "title": "Created At",
                            },
                            "last_active_at": {
                                "anyOf": [
                                    {"type": "string", "format": "date-time"},
                                    {"type": "null"},
                                ],
                                "title": "Last Active At",
                                "description": "When the session was last used, recorded at most once per activity_interval (five minutes by default)",
                            },
                            "expires_at": {
                                "type": "string",
                                "format": "date-time",
                                "title": "Expires At",
                            },
                            "revoked_at": {
                                "anyOf": [
                                    {"type": "string", "format": "date-time"},
                                    {"type": "null"},
                                ],
                                "title": "Revoked At",
                            },
                            "current": {
                                "type": "boolean",
                                "title": "Current",
                                "description": "Whether this is the session that authenticated the request",
                            },
                        },
                        "type": "object",
                        "required": [
                            "id",
                            "status",
                            "client_id",
                            "client_name",
                            "user_agent",
                            "ip",
                            "login_method",
                            "created_at",
                            "last_active_at",
                            "expires_at",
                            "revoked_at",
                            "current",
                        ],
                        "title": "SessionInfo",
                        "description": "One of the caller's sessions. Never carries its token or hash.",
                    },
                    "SessionList": {
                        "properties": {
                            "sessions": {
                                "items": {"$ref": "#/components/schemas/SessionInfo"},
                                "type": "array",
                                "title": "Sessions",
                                "description": "Newest first",
                            },
                            "next_cursor": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "title": "Next Cursor",
                                "description": "Pass as `cursor` to fetch the next page; null on the last page",
                            },
                        },
                        "type": "object",
                        "required": ["sessions", "next_cursor"],
                        "title": "SessionList",
                    },
                    "HTTPValidationError": {
                        "properties": {
                            "detail": {
                                "items": {
                                    "$ref": "#/components/schemas/ValidationError"
                                },
                                "type": "array",
                                "title": "Detail",
                            }
                        },
                        "type": "object",
                        "title": "HTTPValidationError",
                    },
                    "ValidationError": {
                        "properties": {
                            "loc": {
                                "items": {
                                    "anyOf": [{"type": "string"}, {"type": "integer"}]
                                },
                                "type": "array",
                                "title": "Location",
                            },
                            "msg": {"type": "string", "title": "Message"},
                            "type": {"type": "string", "title": "Error Type"},
                            "input": {"title": "Input"},
                            "ctx": {"type": "object", "title": "Context"},
                        },
                        "type": "object",
                        "required": ["loc", "msg", "type"],
                        "title": "ValidationError",
                    },
                    "PasswordGrantRequest": {
                        "deprecated": True,
                        "properties": {
                            "grant_type": {
                                "type": "string",
                                "const": "password",
                                "title": "Grant Type",
                                "description": "The OAuth 2.0 grant type",
                            },
                            "client_id": {
                                "type": "string",
                                "title": "Client Id",
                                "description": "The client identifier",
                            },
                            "client_secret": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "title": "Client Secret",
                                "description": "The client secret (for confidential clients)",
                            },
                            "username": {
                                "type": "string",
                                "title": "Username",
                                "description": "The resource owner username",
                            },
                            "password": {
                                "type": "string",
                                "title": "Password",
                                "description": "The resource owner password",
                            },
                            "scope": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "title": "Scope",
                                "description": "Space-delimited list of scopes",
                            },
                        },
                        "type": "object",
                        "required": ["grant_type", "client_id", "username", "password"],
                        "title": "PasswordGrantRequest",
                    },
                    "TokenResponse": {
                        "properties": {
                            "token_type": {
                                "type": "string",
                                "title": "Token Type",
                                "description": "The type of token, usually 'Bearer'",
                            },
                            "access_token": {
                                "type": "string",
                                "title": "Access Token",
                                "description": "The issued access token",
                            },
                            "expires_in": {
                                "anyOf": [{"type": "integer"}, {"type": "null"}],
                                "default": None,
                                "title": "Expires In",
                                "description": "Lifetime of the access token in seconds",
                            },
                            "refresh_token": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "title": "Refresh Token",
                                "description": "Token used to obtain new access tokens",
                            },
                            "refresh_token_expires_in": {
                                "anyOf": [{"type": "integer"}, {"type": "null"}],
                                "default": None,
                                "title": "Refresh Token Expires In",
                                "description": "Lifetime of the refresh token in seconds",
                            },
                            "scope": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "title": "Scope",
                                "description": "Space-delimited list of scopes associated with the access token",
                            },
                            "id_token": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "title": "Id Token",
                                "description": "OIDC ID token (used by Apple, Google, etc.)",
                            },
                        },
                        "type": "object",
                        "required": ["token_type", "access_token"],
                        "title": "TokenResponse",
                    },
                    "MFAGrantRequest": {
                        "description": "Finishes a password grant that answered 403 mfa_required.",
                        "properties": {
                            "grant_type": {
                                "const": "urn:cross-auth:grant-type:mfa",
                                "description": "The Cross Auth MFA grant type",
                                "title": "Grant Type",
                                "type": "string",
                            },
                            "client_id": {
                                "description": "The client of the password grant",
                                "title": "Client Id",
                                "type": "string",
                            },
                            "mfa_token": {
                                "description": "The mfa_token the password grant returned",
                                "title": "Mfa Token",
                                "type": "string",
                            },
                            "otp": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "description": "A code from the authenticator app; or recovery_code",
                                "title": "Otp",
                            },
                            "recovery_code": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "description": "A recovery code; or otp",
                                "title": "Recovery Code",
                            },
                        },
                        "required": ["grant_type", "client_id", "mfa_token"],
                        "title": "MFAGrantRequest",
                        "type": "object",
                    },
                    "TokenErrorResponse": {
                        "properties": {
                            "error": {
                                "anyOf": [
                                    {
                                        "enum": [
                                            "invalid_request",
                                            "invalid_client",
                                            "invalid_grant",
                                            "unauthorized_client",
                                            "unsupported_grant_type",
                                            "invalid_scope",
                                        ],
                                        "type": "string",
                                    },
                                    {"type": "string"},
                                ],
                                "description": "Error code as per OAuth 2.0 specification",
                                "title": "Error",
                            },
                            "error_description": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "description": "Human-readable explanation of the error",
                                "title": "Error Description",
                            },
                            "error_uri": {
                                "anyOf": [{"type": "string"}, {"type": "null"}],
                                "default": None,
                                "description": "URI to a web page with more information about the error",
                                "title": "Error Uri",
                            },
                        },
                        "type": "object",
                        "required": ["error"],
                        "title": "TokenErrorResponse",
                    },
                }
            },
        }
    )
