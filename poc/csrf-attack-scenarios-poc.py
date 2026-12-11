#!/usr/bin/env python3
# csrf-attack-scenarios-poc.py -- offline CSRF defense-boundary audit.
# LAB-ONLY: simulates the README's replay matrix against an embedded route
# table (route -> enforced defense), then applies SameSite delivery semantics.
# No HTTP requests are sent; the "victim" is a fixture dict.
#
# Scope:         safe. Pure logic; print-only.
# What it proves:
#   1. The defense boundary map: per-route enforcement vs the middleware line.
#   2. The replay matrix verdicts: token-drop, origin-omission, text/plain
#      parser tolerance -- found by simulation, not by spraying a live target.
#   3. SameSite delivery: which forged requests the browser would actually
#      attach cookies to (Lax ships cookies on top-level GET navigations).
# Expected output:
#   SUMMARY: 8 routes mapped, boundary at route 2; 6 forgeable, 2 of them
#            deliverable under SameSite=Lax
# Run: python csrf-attack-scenarios-poc.py

ROUTES = [
    # (path, method, defense)  -- defense: token|origin|none|json-header
    ("/settings/email", "POST", "token"),          # behind the middleware
    ("/settings/email", "GET", "none"),            # legacy GET mutation
    ("/orders/create", "POST", "token"),
    ("/api/v1/prefs", "POST", "none"),             # predates the middleware
    ("/api/v0/export", "POST", "origin"),          # outside route groups
    ("/oauth/link", "GET", "none"),                # login-CSRF surface
    ("/api/v2/transfer", "POST", "json-header"),
    ("/settings/2fa", "POST", "token"),
]

MUTATING_GET_EXCUSES = {"X-HTTP-Method-Override": "POST"}

def forged_requests(path, method, defense):
    """Yield (label, would_succeed) replay-matrix probes for one route."""
    out = []
    if defense == "token":
        out.append(("token dropped", False))       # presence enforced
        out.append(("token mutated one char", False))
    elif defense == "origin":
        out.append(("Origin omitted", True))       # proxy-strip family
        out.append(("Origin: evil", True))         # reflection bug
    elif defense == "none":
        out.append(("no defense present", True))
    elif defense == "json-header":
        out.append(("simple request text/plain", True))  # parser tolerance
    return out

def samesite_delivers(method, samesite="Lax"):
    """Lax ships cookies on top-level navigations; GET qualifies."""
    if samesite == "None":
        return True
    if samesite == "Lax":
        return method == "GET"
    return False                                   # Strict blocks all

def audit():
    print("[1] defense boundary map (defense layers: token > origin > none)")
    boundary = None
    forgeable = []
    for i, (path, method, defense) in enumerate(ROUTES):
        mark = ""
        if defense in ("none", "origin") and boundary is None:
            boundary = i
            mark = "  <-- boundary starts here"
        print("    %-22s %-6s %-12s%s" % (path, method, defense, mark))
        for label, ok in forged_requests(path, method, defense):
            if ok:
                forgeable.append((path, method, label))
    print("[2] replay verdicts at the boundary")
    for path, method, label in forgeable:
        delivers = samesite_delivers(method)
        print("    %-22s %-6s %-26s forgeable%s" %
              (path, method, label,
               " + SameSite=Lax delivers it" if delivers else ""))
    return boundary, forgeable

def main():
    print("=== csrf-attack-scenarios-poc -- offline boundary audit ===\n")
    boundary, forgeable = audit()
    print("\n--- SUMMARY ---")
    deliverable = sum(1 for _, m, _ in forgeable if samesite_delivers(m))
    print("SUMMARY: %d routes mapped, boundary at route %d; %d forgeable, "
          "%d deliverable under SameSite=Lax"
          % (len(ROUTES), (boundary or 0) + 1, len(forgeable), deliverable))

if __name__ == "__main__":
    main()
