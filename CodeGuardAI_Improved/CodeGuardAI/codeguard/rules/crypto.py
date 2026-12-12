"""Cryptography rules (CG060-CG063)."""
from __future__ import annotations

import ast
import re

from .base import Hit, hit_for, rule

CWE_327 = "https://cwe.mitre.org/data/definitions/327.html"
SECURITY_WORDS = {
    "password", "passwd", "pwd", "pass", "token", "secret", "auth", "login", "credential", "credentials",
    "hmac", "signature", "sign", "salt", "session", "otp", "apikey", "api_key", "reset", "verify", "hash_password",
}
BENIGN_WORDS = {"checksum", "etag", "cache", "fingerprint", "dedupe", "dedup", "cachekey", "filehash", "file_hash", "content_hash", "digest_file", "gravatar", "id", "key_for"}
RANDOM_SECURITY_WORDS = {
    "token", "secret", "password", "passwd", "pwd", "key", "salt", "nonce", "otp", "session", "csrf", "auth",
    "apikey", "reset", "verification", "pin", "invite", "iv",
}
RANDOM_FUNCS = {"random", "randint", "randrange", "choice", "choices", "getrandbits", "sample", "shuffle", "uniform", "randbytes"}
WEAK_HASHES = {"md5", "sha1", "md4", "md2"}


def _tokens(names):
    out = set()
    for name in names:
        out.add(name.lower())
        out.update(w.lower() for w in re.split(r"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])", name) if w)
    return out


def _identifiers_in(node) -> list:
    names = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.append(sub.id)
        elif isinstance(sub, ast.Attribute):
            names.append(sub.attr)
        elif isinstance(sub, ast.keyword) and sub.arg:
            names.append(sub.arg)
    return names


@rule(
    id="CG060", name="Weak hash algorithm (MD5/SHA-1)", category="Cryptography", severity="Medium", confidence="Medium",
    description="MD5 or SHA-1 is used; both are broken for security purposes.",
    recommendation="Use SHA-256 or better for integrity, and a password hashing function (bcrypt, scrypt, argon2, hashlib.scrypt) for passwords. If the hash is only a non-security checksum, pass usedforsecurity=False.",
    why="Attackers can create two different inputs with the same MD5/SHA-1 hash, and these hashes are fast enough to brute-force passwords.",
    consequence="Forged signatures or tokens, and password databases that can be cracked quickly after a leak.",
    vulnerable_example="import hashlib\n\nstored = hashlib.md5(password.encode()).hexdigest()",
    safe_example="import hashlib, os\n\nsalt = os.urandom(16)\nstored = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)",
    references=(CWE_327, "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"),
    equivalents=("B303", "B324"),
    positive=(
        "import hashlib\ndef hash_password(p):\n    return hashlib.md5(p.encode()).hexdigest()\n",
        "import hashlib\ntoken = hashlib.sha1(x).hexdigest()\n",
        "import hashlib\nh = hashlib.new('md5', data)\n",
        "import hashlib\nh = hashlib.md5(data)\n",
    ),
    negative=(
        "import hashlib\nh = hashlib.sha256(data)\n",
        "import hashlib\nh = hashlib.md5(data, usedforsecurity=False)\n",
        "import hashlib\nh = hashlib.new('sha256')\n",
    ),
)
def check_weak_hash(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call) or ""
        algo = None
        if qual.startswith("hashlib.") and qual.split(".")[-1] in WEAK_HASHES:
            algo = qual.split(".")[-1]
        elif qual in {"hashlib.new"} and call.args and isinstance(call.args[0], ast.Constant) and str(call.args[0].value).lower() in WEAK_HASHES:
            algo = str(call.args[0].value).lower()
        elif qual.startswith(("Crypto.Hash.MD5", "Crypto.Hash.SHA1", "Cryptodome.Hash.MD5", "Cryptodome.Hash.SHA1")) and qual.endswith(".new"):
            algo = "md5/sha1"
        if not algo:
            continue
        flag = ctx.kwarg(call, "usedforsecurity")
        if isinstance(flag, ast.Constant) and flag.value is False:
            continue
        words = _tokens(ctx.context_names(call) + _identifiers_in(call))
        if words & SECURITY_WORDS:
            yield hit_for(call, severity="High", confidence="High", status="Confirmed",
                          detail=f"{algo.upper()} appears to be used in a security-sensitive context (names such as {sorted(words & SECURITY_WORDS)[0]!r}).")
        elif words & BENIGN_WORDS:
            yield hit_for(call, severity="Informational", confidence="Low",
                          detail=f"{algo.upper()} looks like a non-security checksum or cache key. Add usedforsecurity=False to document the intent.")
        else:
            yield hit_for(call, severity="Low", confidence="Low",
                          detail=f"{algo.upper()} is weak. CodeGuard could not tell whether the digest protects anything security-relevant.")


@rule(
    id="CG061", name="Insecure random number generator for secrets", category="Cryptography", severity="Medium", confidence="Medium",
    description="The random module is used to create a token, password, key or similar secret value.",
    recommendation="Use the secrets module (secrets.token_urlsafe(), secrets.choice()) or os.urandom() for anything an attacker must not guess.",
    why="random is a predictable pseudo-random generator. After seeing a few outputs, attackers can calculate the rest.",
    consequence="Guessable password-reset tokens, session IDs or keys lead to account takeover.",
    vulnerable_example="import random\n\ntoken = ''.join(random.choice(chars) for _ in range(32))",
    safe_example="import secrets\n\ntoken = secrets.token_urlsafe(32)",
    references=("https://cwe.mitre.org/data/definitions/338.html", "https://docs.python.org/3/library/secrets.html"),
    equivalents=("B311",),
    positive=(
        "import random\ntoken = ''.join(random.choice('abc') for _ in range(8))\n",
        "import random\ndef make_password():\n    return random.randint(0, 999999)\n",
        "from random import choice\nsession_id = choice('abc')\n",
    ),
    negative=(
        "import random\nx = random.randint(1, 6)\n",
        "import secrets\ntoken = secrets.token_hex(16)\n",
        "import random\ndice = random.choice([1, 2, 3])\n",
        "import random\nrandom.shuffle(deck)\n",
    ),
)
def check_insecure_random(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call) or ""
        if not (qual.startswith("random.") and qual.split(".")[-1] in RANDOM_FUNCS and qual.count(".") == 1):
            continue
        names = ctx.context_names(call)
        words = _tokens(names)
        hits = words & RANDOM_SECURITY_WORDS
        if hits:
            via_assignment = any(w in _tokens(names[:1]) for w in hits)
            yield hit_for(call, confidence="High" if via_assignment else "Medium", status="Confirmed" if via_assignment else "Possible",
                          detail=f"random.{qual.split('.')[-1]}() feeds a value named like a secret ({sorted(hits)[0]!r}).")


@rule(
    id="CG062", name="Weak cipher, mode or key configuration", category="Cryptography", severity="Medium", confidence="High",
    description="Use of ECB mode, DES/RC4/Blowfish, obsolete SSL/TLS versions, a hardcoded IV/nonce or a short RSA key.",
    recommendation="Use AES-GCM or ChaCha20-Poly1305 (cryptography.hazmat or Fernet), a fresh random nonce for every message, TLS 1.2+ and RSA keys of at least 2048 bits.",
    why="Old ciphers can be broken, ECB reveals patterns in your data, and reusing an IV/nonce can leak plaintext or the key.",
    consequence="Encrypted data can be decrypted or forged by an attacker.",
    vulnerable_example="cipher = AES.new(key, AES.MODE_ECB)",
    safe_example="from cryptography.fernet import Fernet\n\ntoken = Fernet(key).encrypt(data)",
    references=(CWE_327, "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html"),
    equivalents=("B304", "B305", "B502", "B503", "B504", "B505"),
    positive=(
        "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_ECB)\n",
        "from Crypto.Cipher import DES\nc = DES.new(k)\n",
        "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n",
        "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_CBC, iv=b'0000000000000000')\n",
        "from Crypto.PublicKey import RSA\nk = RSA.generate(1024)\n",
    ),
    negative=(
        "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_GCM)\n",
        "import ssl\nctx = ssl.create_default_context()\n",
        "from Crypto.PublicKey import RSA\nk = RSA.generate(4096)\n",
    ),
)
def check_crypto_config(ctx, rule_):
    weak_ciphers = ("DES.new", "DES3.new", "ARC4.new", "ARC2.new", "Blowfish.new", "XOR.new", "algorithms.TripleDES", "algorithms.ARC4", "algorithms.Blowfish", "algorithms.IDEA", "algorithms.CAST5")
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Attribute):
            qual = ctx.qualname(node) or ""
            if node.attr == "MODE_ECB":
                yield hit_for(node, status="Confirmed", confidence="High", title="ECB mode in use", detail="ECB encrypts identical blocks identically and leaks patterns.")
            elif qual in {"ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3", "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1"}:
                yield hit_for(node, severity="High", status="Confirmed", confidence="High", title="Obsolete SSL/TLS protocol version", detail=f"{qual} is deprecated and insecure.")
        elif isinstance(node, ast.Call):
            qual = ctx.call_name(node) or ""
            if any(qual.endswith(w) for w in weak_ciphers):
                yield hit_for(node, severity="High", status="Confirmed", confidence="High", title="Broken cipher algorithm", detail=f"{qual.split('.')[-2] if '.' in qual else qual} is no longer considered secure.")
            elif qual.endswith("modes.ECB"):
                yield hit_for(node, status="Confirmed", confidence="High", title="ECB mode in use", detail="ECB leaks patterns in the plaintext.")
            elif qual == "ssl.wrap_socket":
                yield hit_for(node, confidence="Medium", title="Deprecated ssl.wrap_socket()", detail="ssl.wrap_socket() does not verify certificates by default and was removed in Python 3.12.")
            for kw in node.keywords:
                if kw.arg in {"iv", "nonce"} and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bytes, str)):
                    yield hit_for(node, confidence="High", status="Confirmed", title="Hardcoded IV/nonce", detail=f"{kw.arg}= is a constant; each message needs a fresh random value.")
            if qual.endswith(("RSA.generate", "rsa.generate_private_key", "rsa.generate_private_key")):
                size = ctx.kwarg(node, "key_size") or ctx.kwarg(node, "bits") or (node.args[0] if node.args and qual.endswith("RSA.generate") else None)
                if size is None and qual.endswith("generate_private_key") and len(node.args) > 1:
                    size = node.args[1]
                if isinstance(size, ast.Constant) and isinstance(size.value, int) and size.value < 2048:
                    yield hit_for(node, status="Confirmed", confidence="High", title="Short RSA key", detail=f"A {size.value}-bit RSA key can be factored; use at least 2048 bits.")


@rule(
    id="CG063", name="TLS certificate verification disabled", category="Cryptography", severity="Medium", confidence="High",
    description="HTTPS certificate or hostname checks are switched off.",
    recommendation="Remove verify=False. If you need a private CA, pass verify='/path/to/ca.pem' instead of disabling checks.",
    why="Certificate checks are what prove you are talking to the real server instead of someone in the middle.",
    consequence="Man-in-the-middle attackers can read or alter traffic, including passwords and API keys.",
    vulnerable_example="requests.get(url, verify=False)",
    safe_example="requests.get(url, verify='/etc/ssl/certs/company-ca.pem')",
    references=("https://cwe.mitre.org/data/definitions/295.html", "https://requests.readthedocs.io/en/latest/user/advanced/#ssl-cert-verification"),
    equivalents=("B501", "B323"),
    positive=("import requests\nrequests.get(u, verify=False)\n", "import ssl\nc = ssl._create_unverified_context()\n", "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\n",
              "import ssl\nctx = ssl.create_default_context()\nctx.verify_mode = ssl.CERT_NONE\n"),
    negative=("import requests\nrequests.get(u)\n", "import requests\nrequests.get(u, verify=True)\n", "import requests\nrequests.get(u, verify='/ca.pem')\n"),
)
def check_tls_verify(ctx, rule_):
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Call):
            qual = ctx.call_name(node) or ""
            flag = ctx.kwarg(node, "verify")
            if isinstance(flag, ast.Constant) and flag.value is False:
                yield hit_for(node, status="Confirmed", detail="verify=False disables certificate validation.",
                              suggested_fix={"old": "verify=False", "new": "verify=True"})
            elif qual == "ssl._create_unverified_context":
                yield hit_for(node, status="Confirmed", detail="ssl._create_unverified_context() disables certificate validation.")
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and target.attr == "check_hostname" and isinstance(node.value, ast.Constant) and node.value.value is False:
                    yield hit_for(node, status="Confirmed", detail="check_hostname=False disables hostname verification.")
                elif isinstance(target, ast.Attribute) and target.attr == "verify_mode" and ctx.qualname(node.value) == "ssl.CERT_NONE":
                    yield hit_for(node, status="Confirmed", detail="ssl.CERT_NONE disables certificate validation.")
