#!/usr/bin/env python3
"""Password-protect blog posts on this static site.

The readable originals live in _private/ (git-ignored, never published). This
script encrypts them and writes the locked versions to their public paths,
where blog/protected.js asks the visitor for the password and decrypts in the
browser.

    python3 tools/protect.py            # asks for the password
    MP_PASSWORD=... python3 tools/protect.py

To edit a protected post: edit the copy in _private/, run this again, commit.
To protect another post: move it into _private/ (same relative path), add it
to PAGES below, run this again.

Needs only the Python standard library and the `openssl` command.
"""
import base64
import getpass
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRIVATE = ROOT / "_private"
ITERATIONS = 600_000

# path (relative to the site root) -> how it is locked
#   fragment: keep the page shell (menu, title, date), encrypt only the post body
#   document: encrypt the whole page (standalone interactive embeds)
PAGES = {
    "blog/local-ai-architecture-blueprint.html": "fragment",
    "blog/gemma-4-local-llm-terminology.html": "fragment",
    "blog/interactive/local-ai-architecture.html": "document",
    "blog/interactive/gemma4-terminology.html": "document",
}

BODY_RE = re.compile(
    r'(<!--blog_post_content-->\s*<div class="[^"]*u-post-content[^"]*">)(.*)(</div>\s*<!--/blog_post_content-->)',
    re.S,
)

DOCUMENT_STUB = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex">
  <title>Protected content</title>
</head>
<body style="margin:0;padding:16px;background:#fff;">
{gate}
</body>
</html>
"""


def encrypt(plaintext: bytes, key: bytes) -> str:
    """AES-256-CBC then HMAC-SHA256 over iv+ciphertext; returns base64."""
    iv = secrets.token_bytes(16)
    result = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-K", key[:32].hex(), "-iv", iv.hex()],
        input=plaintext, capture_output=True, check=True,
    )
    signed = iv + result.stdout
    mac = hmac.new(key[32:], signed, hashlib.sha256).digest()
    encoded = base64.b64encode(signed + mac).decode()
    return "\n".join(encoded[i:i + 120] for i in range(0, len(encoded), 120))


def gate(mode: str, salt: bytes, payload: str, script_src: str) -> str:
    return (
        f'<div id="mp-lock" data-mode="{mode}" data-salt="{salt.hex()}" data-iter="{ITERATIONS}">'
        "<noscript><p>This post is password protected. Enable JavaScript to unlock it.</p></noscript></div>\n"
        f'<script id="mp-payload" type="application/octet-stream">\n{payload}\n</script>\n'
        f'<script src="{script_src}"></script>'
    )


def main() -> int:
    missing = [p for p in PAGES if not (PRIVATE / p).is_file()]
    if missing:
        print("Missing readable originals in _private/:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 1

    password = os.environ.get("MP_PASSWORD")
    if not password:
        password = getpass.getpass("Password for the protected posts: ")
        if getpass.getpass("Again: ") != password:
            print("The two passwords differ.", file=sys.stderr)
            return 1
    if len(password) < 8:
        print("Use at least 8 characters (longer is much safer: the encrypted pages are public).", file=sys.stderr)
        return 1

    # One salt per run, shared by every page, so unlocking a post also unlocks its embed.
    salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, ITERATIONS, dklen=64)

    for rel, mode in PAGES.items():
        source = (PRIVATE / rel).read_text(encoding="utf-8")
        script_src = os.path.relpath(ROOT / "blog/protected.js", (ROOT / rel).parent)
        if mode == "fragment":
            match = BODY_RE.search(source)
            if not match:
                print(f"{rel}: could not find the post body", file=sys.stderr)
                return 1
            locked_body = gate(mode, salt, encrypt(match.group(2).encode(), key), script_src)
            output = source[:match.start(2)] + locked_body + source[match.end(2):]
        else:
            output = DOCUMENT_STUB.format(gate=gate(mode, salt, encrypt(source.encode(), key), script_src))
        (ROOT / rel).write_text(output, encoding="utf-8")
        print(f"locked  {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
