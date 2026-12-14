"""Upload a built sdist/wheel to Forgejo's PyPI package registry using GitHub Actions' own
ambient OIDC token - no stored secret at all, unlike forgejo_oidc_upload.py (ITL.Github's
actions/publish-python-package action), which gets its Bearer token via a Keycloak
client_credentials exchange. Here, Forgejo's Authorized Integration trusts GitHub Actions'
token directly (issuer https://token.actions.githubusercontent.com, matched via
--claim-eq repository=<org>/<repo>) - see ITL.Forgejo's reconcile_ci_integrations.py
(GithubOidcStrategy) and docs/1-ci-integrations/1.9-signed-jwt-auth.md.

Requires `permissions: {id-token: write}` on the calling job - that's what makes
ACTIONS_ID_TOKEN_REQUEST_URL/_TOKEN available in the environment.

Reuses forgejo_oidc_upload.py's upload mechanism as-is (twine can't send a Bearer token, only
Basic auth, so this replicates the minimal subset of fields Forgejo's own upload handler reads -
content, sha256_digest, name, version - rather than the full legacy PyPI upload API).
"""

import hashlib
import mimetypes
import os
import re
import sys
import urllib.error
import urllib.request
import uuid

FORGEJO_URL = os.environ["FORGEJO_URL"].rstrip("/")
FORGEJO_ORG = os.environ["FORGEJO_ORG"]
# The Forgejo-generated `aud` claim this integration's tokens must carry - see
# itl-controlplane-sdk-ci's CIIntegration CR .status.audience in the forgejo namespace. Not a
# secret: it only identifies which Authorized Integration a token is meant for, same category
# of value as a client_id.
OIDC_AUDIENCE = os.environ["FORGEJO_OIDC_AUDIENCE"]
DIST_PATH = os.environ.get("DIST_PATH", "dist")

WHEEL_RE = re.compile(r"^(?P<name>[A-Za-z0-9_.]+)-(?P<version>[^-]+)-.+\.whl$")
SDIST_RE = re.compile(r"^(?P<name>[A-Za-z0-9_.]+)-(?P<version>[^-]+)\.tar\.gz$")


def get_github_oidc_token():
    request_url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    request_token = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    url = f"{request_url}&audience={urllib.request.quote(OIDC_AUDIENCE, safe='')}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {request_token}"})
    with urllib.request.urlopen(req) as resp:
        import json
        return json.loads(resp.read())["value"]


def parse_name_version(filename):
    m = WHEEL_RE.match(filename) or SDIST_RE.match(filename)
    if not m:
        raise ValueError(f"Cannot parse package name/version from filename: {filename}")
    return m.group("name"), m.group("version")


def build_multipart(fields, file_field_name, file_path):
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    filename = os.path.basename(file_path)
    content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    with open(file_path, "rb") as f:
        file_bytes = f.read()
    parts.append(
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field_name}"; '
            f'filename="{filename}"\r\nContent-Type: {content_type}\r\n\r\n'
        ).encode()
        + file_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def upload_file(token, file_path):
    filename = os.path.basename(file_path)
    name, version = parse_name_version(filename)
    sha256_digest = hashlib.sha256(open(file_path, "rb").read()).hexdigest()

    fields = {"name": name, "version": version, "sha256_digest": sha256_digest}
    body, content_type = build_multipart(fields, "content", file_path)

    url = f"{FORGEJO_URL}/api/packages/{FORGEJO_ORG}/pypi"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": content_type},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            print(f"Uploaded {filename} -> HTTP {resp.status}")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Upload of {filename} failed: HTTP {e.code}: {e.read().decode(errors='replace')}") from None


def main():
    token = get_github_oidc_token()
    files = [os.path.join(DIST_PATH, f) for f in os.listdir(DIST_PATH) if f.endswith((".whl", ".tar.gz"))]
    if not files:
        print(f"FAILED: no .whl or .tar.gz files found in {DIST_PATH}", file=sys.stderr)
        sys.exit(1)
    for file_path in files:
        upload_file(token, file_path)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001 - top-level entrypoint, surface any failure clearly
        print(f"FAILED: {e}", file=sys.stderr)
        sys.exit(1)
