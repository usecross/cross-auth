---
release type: minor
---

An application can now serve the device's side of the
[device authorization grant](https://auth.usecross.dev/docs/oauth#device-authorization-grant)
itself, at its own paths and with its own request and response bodies. Use it
when released clients already call endpoints of yours and cannot move to
`POST /device/code` and `/token`. Cross-Auth still keeps the state, runs the
checks and the hooks, and creates the session.

```python
from cross_auth.exceptions import CrossAuthException, DeviceCodeError


@app.post("/cli/login")
def start_cli_login(request: Request):
    started = auth.start_device_authorization(request, client_id="example-cli")
    return {"code": started.device_code, "user_code": started.user_code}


@app.post("/cli/login/token")
def poll_cli_login(request: Request, body: Poll):
    try:
        token = auth.redeem_device_code(
            request, client_id="example-cli", device_code=body.code
        )
    except DeviceCodeError as error:
        # The grant's own answer, such as authorization_pending.
        return JSONResponse({"status": error.error}, status_code=400)
    except CrossAuthException as error:
        # A refusal that ends the request: user_can_authenticate or a hook.
        return JSONResponse({"status": error.error}, status_code=error.status_code)
    return {"token": token.access_token}
```

- `auth.start_device_authorization(request, client_id=..., scope=None)` does
  what `POST /device/code` does: it checks the client, runs the `device.code`
  hooks with the device's request and stores the request. It returns a
  `DeviceAuthorizationResponse` with both codes, the verification URIs,
  `expires_in` and `interval`.
- `auth.redeem_device_code(request, client_id=..., device_code=...)` does what
  `/token` does for the device code grant. The poll that collects the approval
  creates the session, through the `token.device_code` and `login` hooks, and
  returns a `TokenResponse`. Until then it raises `DeviceCodeError`, from
  `cross_auth.exceptions`, with the `error` and `error_description` `/token`
  sends: `authorization_pending`, `slow_down`, `access_denied`, `expired_token`,
  `invalid_grant` or `invalid_client`. A refusal from `user_can_authenticate` or
  a hook is raised as the `CrossAuthException` it is; `DeviceCodeError` is one
  too.
- The routes now call the code these methods call, and both work on the same
  requests: one started at a route can be redeemed through the method.

The Django integration does not offer the grant yet.
