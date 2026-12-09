# CSRF attack scenarios: find the boundary where the defense stops

Development teams treat CSRF as solved, and the engagement record disagrees. The defenses are real -- SameSite cookies, synchronizer tokens, Origin checks -- but they are partially deployed, subtly misconfigured, or defeated by an adjacent weakness that lives one subdomain away. My working claim is sharper: in any estate larger than a handful of applications, at least one state-changing request survives the deployed defense, and the job is to find the boundary where the defense stops -- not to re-prove that it works where it works. CSRF is not an absence of tokens; it is the distance between where the cookie is valid and where the server checks anything at all.

## Where SameSite actually stops

SameSite=Lax killed the classic image-tag GET, and everyone knows it. What matters operationally is what Lax permits: top-level navigations with GET still carry the cookie, so any state change reachable by GET remains forgeable, and legacy applications have far more of these than anyone admits -- audit with a route inventory filtered on mutating handlers registered for GET. The next tier is the sibling-subdomain problem: Lax is a same-site check, not a same-origin check, so `app.target.com` and `blog.target.com` are the same site for cookie purposes. An XSS, an open redirect, or even plain HTML injection on any subdomain inside the cookie's domain scope becomes a CSRF delivery platform. I have watched this exact chain produce a CSRF on a money-movement endpoint: the vulnerable host was a forgotten marketing CMS, and the session cookie was scoped to the bare domain. And `SameSite=None` carries its own trap: without `Secure` it is rejected by modern browsers, and with it the cookie crosses every site on the internet -- the attribute that means "no defense" must at least be recognized as that. Before concluding CSRF is dead on a target, map every subdomain inside the cookie scope as potential delivery infrastructure, because the attacker's model of "site" is the spec's, not the org chart's.

## Token defenses and their enumerable failures

Token schemes fail in specific ways you can enumerate by replay. The route registered after the middleware group. The API endpoint that predates the token layer. The handler that validates presence but not value. All are found by replaying every state-changing request with the token removed, mutated by one character, or swapped for another session's token -- and watching for a 200. Double-submit cookies fail when the client reads the cookie and echoes it into a header (any XSS in the origin defeats the pair), and also when the cookie is settable from a sibling subdomain: overwrite the token cookie via a response header on the weaker host, then submit forged requests with a matching pair. Session-bound tokens fail when sessions are not regenerated at login, carrying a pre-authentication token into the authenticated state. Origin/Referer checks fail quietly whenever a proxy strips Origin -- which is why Origin-omission, sending the request with no Origin header at all and receiving a 200, is one of my standard first probes. The replay matrix is mechanical and it is the difference between "we have CSRF protection" (a configuration claim) and "we have CSRF protection" (a demonstrated property of every mutating route):

```
# replay matrix per mutating endpoint (run in Burp Repeater / intruder)
1. drop  X-CSRF-Token / _csrf field        -> 200 = decoration
2. mutate one char of token               -> 200 = presence-only check
3. token from second test session         -> 200 = no session binding
4. strip Origin header entirely           -> 200 = origin check absent
5. Origin: https://evil.example           -> 200 = reflection bug
6. Content-Type: text/plain, JSON-shaped  -> 200 = parser-tolerance bug
```

## JSON, content types, and the verb problem

The modern excuse for skipping tokens is "our API is JSON, browsers cannot cross-site POST that." The excuse has holes. `fetch()` with `Content-Type: text/plain` or `application/x-www-form-urlencoded` delivers a body many permissive backends parse as JSON anyway; some frameworks accept JSON posted as urlencoded fields; and both are CORS-safelisted content types, so no preflight blocks them. Spring- and Ruby-stack endpoints have historically accepted these hybrid bodies. Test every JSON endpoint with a form-encoded and a text/plain body shaped to what the server's parser tolerates -- the acceptance test is the server's own error-to-200 boundary, not the spec. Beyond CSRF proper, check verb tampering: if any state change is reachable by GET (headers like `X-HTTP-Method-Override: POST`, framework route fallbacks), the SameSite question answers itself, because Lax always ships the cookie on top-level GET navigations. The second-order meaning of this section: "JSON-only API" is an input-format claim, and CSRF is a trust-context claim -- the two have no logical relationship, yet the phrase gets used as if it were a defense.

## Login CSRF and the uglier cousins

Login CSRF -- forging a login with the attacker's credentials into the victim's browser -- is under-tested and underrated. The victim unknowingly logs into the attacker's account, enters payment credentials or searches for sensitive data, and the data lands in an attacker-readable session history. No privilege escalation required; the damage is confidence-based, and on support or administrative portals it can direct the victim into attacker-shaped content. The forgeable analogues extend across the estate: OAuth connect flows (link the victim's identity to an attacker-controlled provider account), "remember this device" flows (pre-authorize the attacker's device class), email-preference and 2FA-enrollment flows (downgrade the victim's security posture without their knowledge -- the 2FA case turns a forgotten factor into a permanent one). The verification method is the same two-browser discipline everywhere: one browser performs the forged action from attacker infrastructure, the other observes the victim's state change, and the evidence is both sides of that transaction -- the forged request with its response, and the victim-side state before and after.

## Verification discipline that survives triage

CSRF findings die in triage more often than they die in testing, usually because the PoC could be attributed to the tester's own tooling. The method that holds up: prove the server-side absence of the defense, not just the client-side possibility. Replay the forged request with the token removed -- if it processes, the token was decoration. Replay with a changed Origin -- if it processes, origin checking is absent. Then demonstrate with an actual cross-site form or fetch from a different origin you control, capturing both the request and the state change, from a clean browser profile with no tester cookies. Check the cookie attributes in the same pass: `SameSite=None` without `Secure`, or a session cookie with no SameSite at all on a browser generation that has not yet defaulted it (and note that the browser default Lax is a migration, not a specification guarantee for every client still in your user base). Every claim in the report should trace to a replay the triager can rerun in Repeater in under a minute. A field note on this: my first CSRF finding that carried real money was initially rejected as "theorized," and the acceptance came only after I shipped a single self-contained HTML file the triager could open locally -- the state change appeared in the client's own transaction log within their view. The artifact standard is: the triager replays two requests, sees one state change, done.

## What the second order looks like

The deeper lesson of CSRF work is that the trust boundary is not the origin -- it is the site, and the site is defined by the cookie scope. Every mitigation operating below site granularity -- per-origin tokens, Origin headers, path-scoped cookies -- inherits that boundary and its weakest host. Defenders who get this right scope session cookies narrowly (`Host`-prefixed `__Host-` cookies where the platform allows), audit the whole site for state-changing GETs as a CI check, treat sibling subdomains as adversary-controlled until proven otherwise, and -- the step almost everyone skips -- keep an inventory of mutating endpoints with the defense actually verified on each, so the replay matrix above becomes a regression test instead of an engagement artifact. Defenders who get it wrong add a token to the login form and consider the file closed. The attacker's economics are the best part of the class: no exploit chain, no payload, one form post, and the victim supplies the authentication.

| Defense layer | Fails when | Probe that exposes it | Residual coverage |
|---|---|---|---|
| SameSite=Lax | state change via GET; sibling-subdomain site | GET-mutation replay; sibling XSS | blocks cross-site POST |
| Synchronizer token | route outside middleware; presence-only check | token-drop replay | nothing where absent |
| Double-submit cookie | sibling subdomain sets cookie | cookie-overwrite then forge | nothing once overwritten |
| Origin/Referer check | proxy strips Origin; reflection | origin-omission replay | partial |
| "JSON-only API" | text/plain parser tolerance | form-encoded JSON-shaped body | none |
| `__Host-` cookie scoping | needs secure transport + no domain attr | header inspection | strongest cookie-layer control |

## Defender section: telemetry for the class that looks like the victim

The server-side check that closes most of this class is origin verification at the framework layer, and the minimal correct version fits in a middleware:

```
# minimal correct Origin check for mutating routes (pseudo-middleware)
SAFE_ORIGINS = {"https://app.target.com"}
if request.method in ("POST", "PUT", "DELETE", "PATCH"):
```
origin = request.headers.get("Origin")   # absent Origin -> reject, not allow
if origin is None or origin not in SAFE_ORIGINS:
    return Response(status=403)
```
```

What remains observable when CSRF succeeds: the request arrived from the victim's own browser with the victim's own cookies, so the application log shows a legitimate-looking state change -- the telemetry problem is attribution, not visibility. What still helps: correlate referrer and Origin fields (present in most access logs if you log them explicitly -- default Nginx/Apache formats do not) on mutating endpoints; a cluster of state changes with missing or cross-origin Referrer values is the class's fingerprint. Session-level analytics catch login CSRF: a session whose login IP and prior-session IP differ combined with immediate sensitive-data access from the same session is the pattern. Server-side, the durable control is the endpoint inventory -- an automated regression run of the replay matrix in CI on every mutating route turns CSRF from an annual pentest finding into a build failure. And the honest framing for clients: CSRF is the cheapest attack in the web class -- no exploit chain, no payload, the victim's browser does everything -- which means a defense you have not verified per-endpoint is not a defense; it is a probability.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

**CSRF is not an absence of tokens -- it is the distance between where the cookie is valid and where the server checks anything at all.**
