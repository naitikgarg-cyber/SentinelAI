from pydantic import BaseModel

from app.models import Finding, FindingType


class Guidance(BaseModel):
    meaning: str
    attack: str
    fix: str


GUIDES: dict[str, Guidance] = {
    "dangerous-eval-exec": Guidance(
        meaning="eval() or exec() runs a string as Python code.",
        attack="If any part of that string comes from a user, an attacker can run their own code on your server.",
        fix="Never evaluate user input. Use ast.literal_eval() for plain data, json.loads() for JSON, or an explicit lookup table of allowed actions.",
    ),
    "os-system-call": Guidance(
        meaning="os.system() sends a text command to the operating system shell.",
        attack="If user input is part of the command, an attacker can add extra commands (for example with ; or &&) and take control of the machine.",
        fix="Use subprocess.run([...], shell=False) with a list of arguments, and validate any user value against an allowed list first.",
    ),
    "subprocess-shell-true": Guidance(
        meaning="subprocess was called with shell=True, which runs the command through the shell.",
        attack="Special characters in user input are interpreted by the shell, enabling command injection.",
        fix="Pass the command as a list and leave shell=False (the default).",
    ),
    "unsafe-pickle-load": Guidance(
        meaning="pickle can rebuild arbitrary Python objects, including ones that run code while loading.",
        attack="Loading a malicious pickle file or network message executes the attacker's code.",
        fix="Never unpickle untrusted data. Use JSON or another data-only format instead.",
    ),
    "weak-hash": Guidance(
        meaning="MD5 and SHA-1 are old hash functions that are no longer collision-resistant.",
        attack="Attackers can craft two different inputs with the same hash, or crack hashed passwords quickly.",
        fix="Use SHA-256 or better for integrity. For passwords use a slow password hash such as bcrypt, scrypt or Argon2.",
    ),
    "github-pat": Guidance(
        meaning="A GitHub personal access token is written directly in the code.",
        attack="Anyone who can read the repository can use the token to act as its owner, including pushing code or reading private repos.",
        fix="Revoke the token on GitHub immediately, create a new one, and load it from an environment variable or secrets manager. Remove it from Git history too.",
    ),
    "generic-api-key": Guidance(
        meaning="A string that looks like an API key or secret is in the code.",
        attack="If it is a real key, anyone with access to the code can use the service it unlocks.",
        fix="Check whether it is real. If so, revoke and rotate it and load it from the environment. If it is example text, mark it as a known false positive.",
    ),
}

SECRET_DEFAULT = Guidance(
    meaning="A credential appears to be hard-coded in the source.",
    attack="Anyone who can read the code can reuse the credential.",
    fix="Revoke and rotate it, store the new one in an environment variable or secrets manager, and remove the old value from Git history.",
)

DEPENDENCY_DEFAULT = Guidance(
    meaning="A library this project depends on has a publicly known vulnerability.",
    attack="Attackers can use the published details to exploit applications that run the vulnerable version.",
    fix="Open the advisory linked to the rule id, find the fixed version, upgrade to it, and run your tests.",
)

CODE_DEFAULT = Guidance(
    meaning="This code matches a pattern that is often insecure.",
    attack="Depending on the context, attackers may be able to abuse it to run code, read data or bypass checks.",
    fix="Review how untrusted input reaches this line, validate or escape it, and prefer safer library functions.",
)


def guidance_for(finding: Finding) -> Guidance:
    rule = finding.rule_id or ""
    short_rule = rule.split(".")[-1]
    if short_rule in GUIDES:
        return GUIDES[short_rule]
    if finding.type == FindingType.SECRET:
        return SECRET_DEFAULT
    if finding.type == FindingType.DEPENDENCY:
        return DEPENDENCY_DEFAULT
    return CODE_DEFAULT