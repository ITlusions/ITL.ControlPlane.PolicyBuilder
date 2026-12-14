"""Print a GitHub Actions ambient OIDC token for FORGEJO_OIDC_AUDIENCE to stdout.

Standalone from forgejo_github_oidc_upload.py's own token fetch (which it needs internally
regardless) so the "Verify it installs from Forgejo" step can get its own token for the
Forgejo package index's Basic-auth download endpoint (any username, the token as password -
a different auth shape than the upload endpoint's Bearer-only requirement, confirmed live
this session), without depending on FORGEJO_PACKAGE_USERNAME/TOKEN at all.
"""

import json
import os
import urllib.request

audience = os.environ["FORGEJO_OIDC_AUDIENCE"]
request_url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
request_token = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
url = f"{request_url}&audience={urllib.request.quote(audience, safe='')}"
req = urllib.request.Request(url, headers={"Authorization": f"Bearer {request_token}"})
with urllib.request.urlopen(req) as resp:
    print(json.loads(resp.read())["value"])
