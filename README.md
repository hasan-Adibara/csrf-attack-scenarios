# CSRF attack scenarios: find the boundary where the defense stops

Development teams treat CSRF as solved, and the engagement record disagrees. The defenses are real -- SameSite cookies, synchronizer tokens, Origin checks -- but they are partially deployed, subtly misconfigured, or defeated by an adjacent weakness that lives one subdomain away. My working claim is sharper: in any estate larger than a handful of applications, at least one state-changing request survives the deployed defense, and the job is to find the boundary where the defense stops -- not to re-prove that it works where it works. CSRF is not an absence of tokens; it is the distance between where the cookie is valid and where the server checks anything at all.I measure that distance with what I call the defense boundary map. List every mutating endpoint in the estate (a 40-route application is a half-hour of inventory work), mark which defense each route actually enforces, and the map shows the boundary as a literal line: the routes behind the middleware, the three routes registered before it existed, the two API endpoints the SPA calls with a header the framework never validated. The finding is never the average of the map -- it is the single route on the wrong side of the line. This is also why CSRF testing time is so lopsided: 80 percent of the effort is inventory and boundary drawing, 20 percent is replaying four requests at the weakest point you found.

## Where SameSite actually stops

SameSite=Lax killed the classic image-tag GET, and everyone knows it. What matters operationally is what Lax permits: top-level navigations with GET still carry the cookie, so any state change reachable by GET remains forgeable, and legacy applications have far more of these than anyone admits -- audit with a route inventory filtered on mutating handlers registered for GET. The next tier is the sibling-subdomain problem: Lax is a same-site check, not a same-origin check, so `app.target.com` and `blog.target.com` are the same site for cookie purposes. An XSS, an open redirect, or even plain HTML injection on any subdomain inside the cookie's domain scope becomes a CSRF delivery platform. I have watched this exact chain produce a CSRF on a money-movement endpoint: the vulnerable host was a forgotten marketing CMS, and the session cookie was scoped to the bare domain. And `SameSite=None` carries its own trap: without `Secure` it is rejected by modern browsers, and with it the cookie crosses every site on the internet. Before concluding CSRF is dead on a target, map every subdomain inside the cookie scope as potential delivery infrastructure, because the attacker's model of "site" is the spec's, not the org chart's.

## The operator decision path

The first fork is where to spend the replay matrix. The tempting option is to run it across every mutating endpoint -- thorough, mechanical, defensible. Wrong turn, and the cost is the engagement itself: a 60-route estate at six replay probes per route is 360 requests plus the analysis of each, which is two days spent proving the defense works on the routes it works on. The right move is sampling by suspicion: endpoints registered before the token middleware existed (check the git history of the middleware file against route files), endpoints outside the framework's route groups, and endpoints the mobile team owns (mobile clients never had a browser CSRF model, so their endpoints are the most likely to have skipped the token entirely). Two days of boundary drawing, then thirty replays at the boundary, beats two days of uniform spraying.

The second fork comes when the token drops and the request still returns 200. The tempting option is to file it immediately -- the defense is absent, done. Wrong turn, for a reason I learned expensively: some frameworks return 200 with an error body on CSRF failure (the response code says processed, the body says rejected, the state never changed). A 200 is not a state change. The right move is always the same three-step: replay, then check the body, then verify the state change on the victim side (the settings page still shows the old email; the transaction list does not contain your forged entry). Ten extra seconds per probe, and it is the difference between a finding and a retraction.

The third fork is the sibling-subdomain route. You find a cookie scoped to the bare domain and a weaker sibling host. The tempting option is to report the combination as theoretical -- "if the sibling ever has an XSS." Wrong turn when the sibling actually has something: not always XSS, sometimes just response-header injection or a subdomain takeover, either of which lets you set cookies into the parent scope. The right move is spending the hour to prove the sibling's weakness before writing the chain; I have found the "theoretical" sibling CSRF twice, and both times the missing piece was a subdomain takeover sitting in DNS nobody had looked at since the marketing campaign ended.

## Token defenses and their enumerable failures

Token schemes fail in specific ways you can enumerate by replay. The route registered after the middleware group. The API endpoint that predates the token layer. The handler that validates presence but not value. All are found by replaying every state-changing request with the token removed, mutated by one character, or swapped for another session's token -- and watching for a 200. Double-submit cookies fail when the client reads the cookie and echoes it into a header (any XSS in the origin defeats the pair), and also when the cookie is settable from a sibling subdomain: overwrite the token cookie via a response header on the weaker host, then submit forged requests with a matching pair. Session-bound tokens fail when sessions are not regenerated at login, carrying a pre-authentication token into the authenticated state. Origin/Referer checks fail quietly whenever a proxy strips Origin -- which is why Origin-omission, sending the request with no Origin header at all and receiving a 200, is one of my standard first probes.

The replay matrix is mechanical and it is the difference between "we have CSRF protection" (a configuration claim) and "we have CSRF protection" (a demonstrated property of every mutating route):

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

The modern excuse for skipping tokens is "our API is JSON, browsers cannot cross-site POST that." The excuse has holes. `fetch()` with `Content-Type: text/plain` or `application/x-www-form-urlencoded` delivers a body many permissive backends parse as JSON anyway; and both are CORS-safelisted content types, so no preflight blocks them. Spring- and Ruby-stack endpoints have historically accepted these hybrid bodies. Test every JSON endpoint with a form-encoded and a text/plain body shaped to what the server's parser tolerates -- the acceptance test is the server's own error-to-200 boundary, not the spec. Beyond CSRF proper, check verb tampering: if any state change is reachable by GET (headers like `X-HTTP-Method-Override: POST`, framework route fallbacks), the SameSite question answers itself, because Lax always ships the cookie on top-level GET navigations.

## Login CSRF and the uglier cousins

Login CSRF -- forging a login with the attacker's credentials into the victim's browser -- is under-tested and underrated. The victim unknowingly logs into the attacker's account, enters payment credentials or searches for sensitive data, and the data lands in an attacker-readable session history. No privilege escalation required; the damage is confidence-based. The forgeable analogues extend across the estate: OAuth connect flows (link the victim's identity to an attacker-controlled provider account), "remember this device" flows, email-preference and 2FA-enrollment flows (downgrade the victim's security posture without their knowledge). The verification method is the same two-browser discipline everywhere: one browser performs the forged action from attacker infrastructure, the other observes the victim's state change, and the evidence is both sides of that transaction -- the forged request with its response, and the victim-side state before and after.

## Opsec and cost accounting

CSRF testing is among the quietest activities in web assessment, and that quiet is worth preserving deliberately. The replay matrix writes only to the application's own logs -- the same shape as a user clicking, so no WAF signature fires and no anomaly detector sees anything but normal traffic from your IP. The cost that does exist is in state: every confirmed CSRF replay changes the victim test account's real state, and on a shared test environment those changes propagate to other testers and to any monitoring the client runs on the test tenant. My accounting rule: one dedicated victim account per engagement, a written log of every state change I induced so the client can reset, and forged actions chosen to be reversible where the endpoint allows it (prefer email-preference flips over user deletions). The loudest step in the whole class is the cross-site demonstration from an attacker-controlled origin, because it is the only step where the request arrives from a foreign referrer -- disclose it with timestamps. On the attacker's side of the ledger the economics are the reason the class refuses to die: no payload infrastructure, no exploit chain, one form post, and the victim's browser does the authenticated part for free.

## Failure modes and how they lie to you

The first failure is the 200 that is not a success, described above -- the framework's CSRF rejection dressed as HTTP success. The trap repeats in reverse: a 403 on your forged request does not prove the defense is real, because the 403 may be the token middleware while the endpoint itself remains reachable by a GET variant or a method-override header. Wrong recovery is binary thinking (200 means broken, 403 means protected). Right recovery is always the state check, and a second replay through a different route to the same handler.

The second failure is the token you did not invalidate. You drop the CSRF field, the replay processes, you file the finding -- and the triager replays it and gets a 403, because their session was fresh and the endpoint's token validation only activates after some session age or after the first request. How you notice: findings that only reproduce on your long-lived Burp session. Right recovery is reproducing with a fresh browser profile as the last step of every CSRF verification, because the triager will.

The third failure is the SameSite assumption. You see `SameSite=Lax` on the session cookie and skip the cookie-layer analysis -- but the authentication token is actually a bearer header the SPA reads from localStorage, and the relevant forgery vector is not the cookie at all. How you notice: the app works in incognito with cookies blocked, which means auth does not ride the cookie you analyzed. Right recovery is identifying the actual credential carrier first -- cookie, bearer, mTLS, IP binding -- and pointing the entire replay matrix at the carrier that matters.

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
    origin = request.headers.get("Origin")   # absent Origin -> reject, not allow
    if origin is None or origin not in SAFE_ORIGINS:
        return Response(status=403)
```

What remains observable when CSRF succeeds: the request arrived from the victim's own browser with the victim's own cookies, so the application log shows a legitimate-looking state change -- the telemetry problem is attribution, not visibility. What still helps: correlate referrer and Origin fields (log them explicitly -- default Nginx/Apache formats do not) on mutating endpoints; a cluster of state changes with missing or cross-origin Referrer values is the class's fingerprint. Session-level analytics catch login CSRF: a session whose login IP and prior-session IP differ combined with immediate sensitive-data access from the same session. Server-side, the durable control is the endpoint inventory -- an automated regression run of the replay matrix in CI on every mutating route turns CSRF from an annual pentest finding into a build failure. And the honest framing: a CSRF defense you have not verified per-endpoint is not a defense; it is a probability.

CSRF is not an absence of tokens -- it is the distance between where the cookie is valid and where the server checks anything at all.

## The dialectic: the strongest defense, stated honestly

The strongest CSRF posture I have tested: SameSite=Strict or Lax on every cookie plus an explicit synchronizer token bound to the session and rotated per request on state-changing forms, Origin/Referer validation server-side as the second line, and JSON APIs requiring a custom header so simple-form submissions cannot reach them. Stated that way, the classic class is dead: no token, no custom header, no cookie on cross-site transitions.

The bypass evolution, each rung from real reports. SameSite=Lax dies to sibling subdomains and top-level GETs: a state-changing GET -- the delete link, the unsubscribe URL -- is exactly what Lax permits cross-site. Tokens die to their lifecycle: not rotated after login, leaked in Referer headers, accepted on GET where the form lives. Origin validation dies to the one omitted handler: the legacy export endpoint, where the class returns through the gap. Custom-header requirements die to the CORS bug next door: reflect any origin with credentials and the attacker sends the header freely -- the two defenses share a fate. Where the defense genuinely holds: same-site properties that have no sibling-subdomain story and no GET mutations. How wide is the estate that genuinely has neither? Narrower than most teams assume -- which is the finding.

## End-to-end trace: one email change, from forged form to account

Follow one artifact: a cross-site POST that changes the victim's email address.

1. Lure. The victim, logged into app.example in another tab, opens a forum page the attacker controls.
2. Form. The page auto-submits a POST to app.example/settings/email with email=attacker@example and the token field omitted.
3. Cookie attach. SameSite=Lax does not block top-level form POST cookie attachment, and no token check exists on the handler.
4. Handler. The server validates the session, skips token validation on this route -- the exception list -- and updates the email.
5. Confirmation. No re-authentication is demanded -- the step-up everyone assumes exists.
6. Takeover. The attacker requests password reset; the mail arrives at attacker@example.

The audit lesson: the chain's only weak link is the missing token check plus the missing step-up, and both are invisible in code review that greps for "csrf" -- the exception list is where this class lives.

## Actor tiers: the same endpoint, three opponents

Script kiddie: hosts the classic auto-submitting form from a paste site, mass-mails the link, and hits the handler thousands of times with no token. Defenders see POST bursts with missing-token rejections -- the tier the WAF's generic rules were tuned on.

Organized intrusion set: targets one high-value population with a tailored lure and a sibling-subdomain or Lax-GET variant that produces zero rejections. Defenders see legitimate-shaped requests; the only trace is downstream -- email changes, reset requests, new sessions.

Advanced actor: does not need a forged request at all. They use a same-site XSS, an OAuth account-linking flow, or login-CSRF that logs the victim into the attacker's account so future data is disclosed voluntarily. Telemetry looks like the victim using the product; detection requires correlating account-linkage and email-change events with session history.

## Detection engineering artifact: Splunk for the tokenless state change

The server-side tell that survives all three tiers: a state-changing request whose token field is absent or invalid, accepted. In Splunk:

```spl
index=app_access uri_path IN ("/settings/email","/settings/password","/oauth/link")
| eval token_present=if(isnull(csrf_token) OR csrf_token="","no","yes")
| where method="POST" AND token_present="no"
| stats count by src_ip, user, uri_path
| where count > 1
```

False-positive budget, argued honestly: legacy integrations and mobile SDKs sometimes omit the token legitimately -- two to four named service identities in a mid-size estate, enumerated once and excluded by service account, not IP. After exclusion, steady state is near zero; anything left is an unregistered client or the attack. The cost you cannot waive: the access log must expose a token-presence flag -- most pipelines strip bodies, so this is a logging decision, not a query.

## What I would hunt next

Three surfaces this topic implies. GET mutations: I would enumerate every state-changing GET across the estate -- delete, unsubscribe, approve -- and test each with SameSite=Lax semantics, because the inventory is always longer than anyone admits. The exception list: every route where the CSRF middleware is disabled and why, ranked by the account-control value of the route. And the login CSRF surface: whether logging in via a forged request to an attacker-controlled account is possible, since that variant turns the victim's future activity into disclosure. The form is the visible half; hunt the session semantics underneath.

## Proof of concept

`v5-poc/csrf-attack-scenarios-poc.py` runs the README's defense-boundary exercise offline: it maps an eight-route fixture table with per-route enforcement, draws the boundary line, runs the replay-matrix verdicts, and applies SameSite delivery semantics:

```
[1] defense boundary map (defense layers: token > origin > none)
    /settings/email        POST   token
    /settings/email        GET    none          <-- boundary starts here
    /api/v2/transfer       POST   json-header
[2] replay verdicts at the boundary
    /settings/email        GET    no defense present         forgeable + SameSite=Lax delivers it
    /api/v2/transfer       POST   simple request text/plain  forgeable
SUMMARY: 8 routes mapped, boundary at route 2; 6 forgeable, 2 deliverable under SameSite=Lax
```

Expected output: the route registered before the middleware, the origin-check route that fails on Origin-omission, the text/plain parser-tolerance path, and the legacy GET mutations are all named -- with the Lax-deliverable subset marked, since a forgeable POST behind Lax is a smell, not a finding.

## The lab

`v5-lab/csrf-attack-scenarios-lab.yml` is a fixture app whose routes sit on both sides of a working token middleware, so the replay matrix runs over real HTTP with curl and a fixture session: the protected route 403s on token-drop, the pre-middleware route 200s, the legacy GET mutation succeeds (what Lax delivers), and the transfer endpoint accepts `Content-Type: text/plain` JSON-shaped bodies. `docker compose -f v5-lab/csrf-attack-scenarios-lab.yml up -d`, run the four probe commands from the lab header, and `GET /state` shows which forged writes actually landed. Teardown is `docker compose down --volumes`, and nothing outside the fixture network is touched.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
