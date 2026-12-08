from dataclasses import dataclass

from app.schemas.review import SecurityEvidence


@dataclass(frozen=True)
class Rule:
    title: str
    cwe: str
    owasp: str
    impact: str
    preconditions: str
    remediation: str
    safe_example: str | None = None

    def evidence(self, status="potential", steps=()):
        return SecurityEvidence(
            status=status, cwe=self.cwe, owasp=f"{self.owasp}:2021", impact=self.impact,
            preconditions=self.preconditions, remediation=self.remediation,
            safe_example=self.safe_example, steps=list(steps), confidence_basis={
                "traced": "A concrete source-to-sink path or locally provable condition was observed.",
                "potential": "Some caller, runtime, or control-flow assumptions remain unverified.",
                "pattern": "Recognized syntax or API pattern. Reachability and input trust require review.",
            }[status],
        )


RULES = {
    "sql": Rule("Untrusted data in database query text", "CWE-89", "A03",
                "Query semantics can change and expose or modify database records.",
                "The value must reach an SQL driver as query text.",
                "Pass values as bound parameters and choose identifiers from an allowlist.",
                'cursor.execute("SELECT name FROM users WHERE id = ?", (user_id,))'),
    "shell": Rule("Untrusted data passed to a shell", "CWE-78", "A03",
                  "A shell can interpret user-controlled data as command syntax.",
                  "The call must run with shell interpretation enabled.",
                  "Use a fixed executable and a validated argument list with the shell disabled."),
    "path": Rule("Untrusted data used as a filesystem path", "CWE-22", "A01",
                 "The operation can reach files outside the intended directory.",
                 "The caller must control a path and the process must have filesystem access.",
                 "Use server-owned file identifiers or verified containment beneath a trusted root."),
    "ssrf": Rule("Untrusted URL passed to an HTTP client", "CWE-918", "A10",
                 "Backend requests can reach destinations outside the intended service.",
                 "The HTTP client must accept the supplied destination.",
                 "Use a fixed destination or an allowlist, restrict egress, and validate redirects."),
    "execution": Rule("Untrusted data passed to a dynamic code evaluator", "CWE-95", "A03",
                      "Input can be interpreted as program instructions.",
                      "The evaluator must receive user-controlled text.",
                      "Use explicit parsers or a dispatch table of permitted operations."),
    "deserialize": Rule("Untrusted data passed to an unsafe deserializer", "CWE-502", "A08",
                        "Deserialization can create unexpected objects or invoke behavior.",
                        "The loader must accept payload types with executable behavior.",
                        "Use a data-only format and schema validation or an explicit safe loader."),
    "credential": Rule("Possible hardcoded credential", "CWE-798", "A07",
                       "A real credential would be exposed to readers of the source.",
                       "The literal must be an active secret.",
                       "Remove the literal, load the credential at runtime, and rotate an exposed secret."),
    "hash": Rule("Weak hash algorithm", "CWE-328", "A02",
                 "A weak digest can undermine a security-sensitive integrity or credential check.",
                 "The digest must be relied on for security.",
                 "Use a maintained password hashing algorithm for passwords and an approved digest or MAC for integrity."),
    "random": Rule("Non-cryptographic randomness", "CWE-338", "A02",
                   "A security token can become predictable.",
                   "The random value must protect an authentication or security decision.",
                   "Use a cryptographic random generator for tokens and secrets."),
    "temp": Rule("Predictable filename in a temporary directory", "CWE-377", "A04",
                 "A predictable filename may collide with files or links created by another process.",
                 "An attacker must be able to affect the shared temporary directory.",
                 "Use tempfile.NamedTemporaryFile or mkstemp for exclusive creation."),
    "regex": Rule("Untrusted regular expression pattern", "CWE-1333", "A04",
                  "Certain patterns can consume excessive CPU time during matching.",
                  "The value must control the pattern used in a match.",
                  "Use fixed patterns for validation or escape user input used in literal searches."),
    "regex-repeat": Rule("Nested repetition in a regex applied to external input", "CWE-1333", "A04",
                         "Matching can consume excessive CPU on some inputs.",
                         "The matching engine must backtrack and the caller must influence the matched text.",
                         "Simplify repeated expressions and cap the length of accepted input."),
    "token-presence": Rule("Presence-only token check", "CWE-640", "A07",
                           "A nonempty string can pass the visible gate.",
                           "This check must authorize the reset or another protected operation.",
                           "Verify a server-issued token's integrity, expiry, account binding and single use."),
    "authorization": Rule("Authorization may rely on caller-supplied role or identity", "CWE-862", "A01",
                          "The visible check can allow access without trusted authorization state.",
                          "The value must come from the caller and no external control must enforce access.",
                          "Use a verified principal and check its permission for the specific action and object."),
    "template": Rule("Untrusted input used as template source", "CWE-1336", "A03",
                     "Data can be interpreted by the template engine instead of rendered as a value.",
                     "The application must compile input as template text.",
                     "Select a trusted template and pass user values through its rendering context."),
    "ldap": Rule("Untrusted data used in an LDAP filter", "CWE-90", "A03",
                 "A caller may change the scope or semantics of a directory query.",
                 "The receiver must be an LDAP client and the input must reach its filter argument.",
                 "Use an LDAP filter builder or escape assertion values with the LDAP library."),
    "xpath": Rule("Untrusted data used in an XPath expression", "CWE-643", "A03",
                  "A caller may change what XML data the expression selects.",
                  "The expression must be evaluated against the application's parsed document.",
                  "Keep XPath expressions fixed and pass values through supported variable bindings."),
}

BANDIT_RULES = {
    "B102": "execution", "B105": "credential", "B106": "credential", "B107": "credential",
    "B108": "temp", "B301": "deserialize", "B303": "hash", "B307": "execution", "B311": "random",
    "B324": "hash", "B506": "deserialize", "B602": "shell", "B605": "shell", "B608": "sql",
}
