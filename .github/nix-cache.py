#!/usr/bin/env python3
"""Nix cache access for this repository's CI, from the job's GitHub OIDC token.

    nix-cache.py token

The repository variable NIX_CACHE (JSON: `url` of the Attic server, `cache`,
its `key`, the token `exchange` URL) names the cache. The job's OIDC token
(audience `attic.nix-cache`; the job needs `permissions: id-token: write`) is
traded there for an Attic token. A job on `main` may pull and push the cache;
others pull it (their token pushes only to a cache of untrusted builds, which
this workflow does not use); fork pull requests get no OIDC token and build
without the cache.

`token` writes, in $RUNNER_TEMP/nix-cache:
  netrc                     the token for Nix's reads of the cache
  config/attic/config.toml  the attic client's server `ci` with the token
and the step outputs `substituter`, `key` (empty without a token: no cache),
`cache` (its name) and `push` (`true` if the token may push to it). Run it again
before pushing: the token lasts an hour. The token is only ever in those two
files (mode 0600), never on a command line or in the log.
"""

import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

AUDIENCE = "attic.nix-cache"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt"
ATTIC_CLAIM = "https://jwt.attic.rs/v1"


def http_json(request: urllib.request.Request, what: str) -> dict:
    request.add_header("User-Agent", "nix-cache/1")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = json.load(response)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{what}: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise RuntimeError(f"{what}: {getattr(e, 'reason', e)}") from None
    if not isinstance(body, dict):
        raise TypeError(f"{what}: not a JSON object")
    return body


def oidc_token() -> str:
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query) + [("audience", AUDIENCE)]
    request = urllib.request.Request(
        urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query))),
        headers={"Authorization": f"bearer {os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']}"},
    )
    return http_json(request, "OIDC token request")["value"]


def exchange(url: str, subject_token: str) -> str:
    form = urllib.parse.urlencode(
        {
            "grant_type": GRANT_TYPE,
            "subject_token": subject_token,
            "subject_token_type": JWT_TYPE,
            "audience": "attic",
        }
    ).encode()
    token = http_json(urllib.request.Request(url, data=form), "exchange").get("access_token")
    if not isinstance(token, str) or not token or not token.isprintable() or " " in token:
        raise RuntimeError("exchange: no usable access_token")
    return token


def may_push(token: str, cache: str) -> bool:
    """Whether the token's Attic claim lets it push to `cache`."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return claims[ATTIC_CLAIM]["caches"][cache].get("w") == 1
    except (IndexError, KeyError, TypeError, AttributeError, ValueError):
        return False


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def outputs(**values: str) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.writelines(f"{name}={value}\n" for name, value in values.items())


def token() -> int:
    config = json.loads(os.environ.get("NIX_CACHE") or "{}")
    if not config:
        print("::notice::No NIX_CACHE variable: building without the cache")
        outputs(substituter="", key="", cache="", push="false")
        return 0
    if not os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"):
        print("::notice::No OIDC token (a fork's pull request): building without the cache")
        outputs(substituter="", key="", cache="", push="false")
        return 0
    try:
        attic = exchange(config["exchange"], oidc_token())
    except (RuntimeError, TypeError, KeyError) as e:
        print(f"::warning::No cache token, building without the cache: {e}")
        outputs(substituter="", key="", cache="", push="false")
        return 0
    server = config["url"].rstrip("/") + "/"
    host = urllib.parse.urlsplit(server).hostname
    state = Path(os.environ["RUNNER_TEMP"]) / "nix-cache"
    write_private(state / "netrc", f"machine {host} login attic password {attic}\n")
    write_private(
        state / "config" / "attic" / "config.toml",
        'default-server = "ci"\n\n[servers.ci]\n'
        f"endpoint = {json.dumps(server)}\ntoken = {json.dumps(attic)}\n",
    )
    push = may_push(attic, config["cache"])
    outputs(
        substituter=server + config["cache"],
        key=config["key"],
        cache=config["cache"],
        push="true" if push else "false",
    )
    print(f"Cache {config['cache']}: pull{', push' if push else ''}")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] != ["token"]:
        sys.exit(__doc__)
    sys.exit(token())
