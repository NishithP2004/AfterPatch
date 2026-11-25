"""Best-effort per-entrypoint auth detection for Go and Java.

This is intentionally approximate (keyword/annotation driven), analogous to the Python
wrapper-aware mapper but weaker: Go/Java auth is expressed through many framework-specific
mechanisms (middleware chains, servlet filters, web.xml security-constraints, Spring Security
config beans) that a static per-file pass cannot fully resolve. We therefore return a
tri-state and bias toward *not* over-claiming "pre-auth":

    False -> an auth gate was detected for/around this entrypoint (treat as NOT unauth)
    True  -> an explicit "open/permit-all" marker was found (treat as unauth)
    None  -> unknown; no auth signal either way (ranked by proximity, flagged as unverified)

Callers should document the approximation to users.
"""
from __future__ import annotations
import re

# Generic auth-check tokens seen in handler bodies / middleware names / call chains.
_AUTH_TOKEN = re.compile(
    r"(?i)("
    r"authenticat|authoriz|require[_]?auth|check[_]?auth|must[_]?auth|ensure[_]?auth|"
    r"verify[_]?token|validate[_]?token|require[_]?login|login[_]?required|"
    r"check[_]?permission|has[_]?permission|require[_]?role|require[_]?perm|"
    r"bearer[_]?token|jwt[_]?(auth|middleware|verify)|"
    r"middleware\.auth|auth[_]?(middleware|required|handler|filter|guard|check|interceptor)|accesscontrol|"
    r"isauthenticated|getauthenticateduser|reqsignedin|reqgrafanaadmin|reqeditorrole|reqorgadmin"
    r")"
)

# ---- Java annotation sets -------------------------------------------------
# method/class annotations that assert an auth gate
_JAVA_AUTH_ANN = {
    "PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "DenyAll",
    "Authenticated", "ServletSecurity", "RequiresAuthentication", "RequiresPermissions",
    "RequiresRoles", "RequiresUser",
}
# annotations that explicitly OPEN an endpoint
_JAVA_OPEN_ANN = {"PermitAll", "AnonymousAllowed"}


def java_auth(method_anns: set[str], class_anns: set[str]) -> bool | None:
    """Tri-state auth verdict for a Java entrypoint given its method+class annotations."""
    # Method-level wins over class-level.
    if method_anns & _JAVA_OPEN_ANN:
        return True
    if method_anns & _JAVA_AUTH_ANN:
        return False
    if class_anns & _JAVA_AUTH_ANN:
        # class-wide gate, no method-level override
        if method_anns & _JAVA_OPEN_ANN:
            return True
        return False
    if class_anns & _JAVA_OPEN_ANN:
        return True
    return None


def go_auth(call_text: str, receiver_text: str = "", body_text: str = "") -> bool | None:
    """Tri-state auth verdict for a Go entrypoint.

    call_text:     the route-registration call (args may name middleware)
    receiver_text: the router/group variable it is registered on (e.g. `authed.GET`)
    body_text:     the handler function body, scanned for in-handler auth checks
    """
    for blob in (receiver_text, call_text, body_text):
        if blob and _AUTH_TOKEN.search(blob):
            return False
    return None
