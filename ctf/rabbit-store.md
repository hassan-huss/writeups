# Rabbit Store

**Platform:** TryHackMe
**Category:** Web — mass assignment, IDOR, SSRF
**Status:** In progress — foothold chain documented; privilege escalation to be completed from my own notes (see end).

## Summary

Registration is vulnerable to **mass assignment**: adding an extra field to the signup
request grants a privileged subscription the UI never offers. From the authenticated
dashboard, an **IDOR** exposes other users' uploads, and an **SSRF** in a URL parameter
makes the server fetch internal resources. The open Erlang ports strongly suggest the
next pivot is an internal service (see hypothesis below).

## Recon

```
nmap -sC -sV <ip>
4369/tcp  open  epmd        # Erlang Port Mapper Daemon
25672/tcp open  unknown     # Erlang distribution port
```

`epmd` + the Erlang distribution port are the fingerprint of an **Erlang/RabbitMQ** stack —
worth remembering for the SSRF pivot.

Virtual hosts:
- `cloudsite.thm` — marketing site
- `storage.cloudsite.thm` — the application (login/register)

### Content discovery

```
gobuster dir -u http://cloudsite.thm/ ...
# /assets -> config-scss.bat, leaking a developer's local path:
#   cd E:\smarteye\consulting\3\html\assets
#   sass --watch scss/style.scss:css/style.css

gobuster dir -u http://storage.cloudsite.thm/ ...
# /images /assets /css /js /fonts
```

The app front-end reveals an API and a subscription gate:

```js
// from the login flow
if (response.data === "inactive")  window.location.replace("/dashboard/inactive");
else if (response.data === "active") window.location.replace("/dashboard/active");
```

## Foothold

### Mass assignment → active subscription

Registering normally (`aa@test.com:password`) returns a JWT and redirects to
`/dashboard/inactive`:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.<...subscription":"inactive"...>.<sig>
```

Tampering with the cookie to flip `inactive`→`active` fails (`invalid cookie` — the
signature doesn't match), and cracking the JWT secret with a wordlist doesn't work. So
don't attack the token — attack what mints it. The register endpoint trusts an extra
field it should ignore:

```http
POST /api/register HTTP/1.1
Content-Type: application/json

{"email":"real@test.com","password":"password","subscription":"active"}
```

The server assigns the client-supplied `subscription` value, and the new account is
issued an **active** JWT legitimately — a textbook mass-assignment flaw.

### IDOR on uploads

The active dashboard exposes `/api/uploads/<filename>`, which serves files belonging to
other accounts with no authorization check (IDOR). Useful for enumeration, though the
exposed files alone didn't lead anywhere critical.

### SSRF

A URL parameter on the server is fetched server-side. Supplying an internal address:

```
http://127.0.0.1
```

returns a response from the server itself, confirming **server-side request forgery** —
the app will fetch internal/loopback resources on our behalf.

## Next steps (hypothesis — not yet verified in my notes)

> I'm marking this honestly rather than inventing a finish. The documented work above is
> what I confirmed. The likely continuation, given the recon:

- The SSRF is the pivot. The `epmd` (4369) and Erlang distribution (25672) ports point to
  a **RabbitMQ** deployment, which normally also exposes a management API (default
  `:15672`) bound to localhost. The SSRF should be pointed at internal ports to reach
  that management interface (or other loopback-only services) that aren't exposed
  externally.
- From there the usual path is leaked/guessable RabbitMQ management credentials or the
  Erlang cookie, leading to code execution on the host.

**TODO:** finish from my own notes — exact SSRF target port(s), what the internal service
exposed, and the privesc to root.

## Remediation

- **Mass assignment:** bind only an explicit allow-list of fields from the request;
  never let the client set `subscription`/role/privilege attributes. Set those
  server-side from trusted state.
- **IDOR:** enforce per-object authorization on `/api/uploads/<filename>` — check the
  requesting user owns the resource, and use unguessable identifiers.
- **SSRF:** validate and allow-list outbound URLs, block loopback/link-local/internal
  ranges, disable unused URL schemes, and don't let user input drive server-side fetches.
- Don't ship developer artifacts (`config-scss.bat` leaking local paths) to production.
- Bind RabbitMQ management and Erlang distribution to localhost/firewalled interfaces and
  rotate the Erlang cookie; never rely on them being "internal only" when an SSRF exists.
