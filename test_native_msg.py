#!/usr/bin/env python3
"""Exercise the packaged native host using only temporary credentials and mocks."""

import base64
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def frame(message):
    data = json.dumps(message).encode()
    return struct.pack("<I", len(data)) + data


def run_host(binary, home, requests, status=0):
    # No real fingerprint service, desktop notifications, or user data.
    env = dict(HOME=str(home), PATH=str(home), STATUS=str(status))
    process = subprocess.run(
        [binary, "--mode=native", "--backend=memory"],
        env=env, input=b"".join(map(frame, requests)), capture_output=True, timeout=15,
    )
    if process.returncode:
        raise RuntimeError(process.stderr.decode())
    stream = io.BytesIO(process.stdout)
    responses = []
    for request in requests:
        size, = struct.unpack("<I", stream.read(4))
        response = json.loads(stream.read(size))
        assert response["requestId"] == request["requestId"], response
        responses.append(response)
    assert not stream.read(), "unexpected data on native messaging stdout"
    return responses


def main(binary):
    origin = "https://example.org"
    challenge = base64.b64encode(os.urandom(32)).decode()
    create = {
        "type": "create", "requestId": "register", "origin": origin,
        "options": {
            "challenge": challenge,
            "rp": {"id": "example.org", "name": "Test"},
            "user": {"id": "YQ==", "name": "test", "displayName": "Test User"},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"residentKey": "required"},
        },
    }
    get = {
        "type": "get", "requestId": "signin", "origin": origin,
        "options": {"challenge": challenge, "rpId": "example.org"},
    }
    mismatch = dict(get, origin="https://unrelated.example", requestId="mismatch")
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        config = home / ".config/tpm-fido/config"
        config.parent.mkdir(parents=True)
        config.write_text("FPRINTD_FINGER=left-thumb\n")
        verify = home / "fprintd-verify"
        verify.write_text(
            '#!/bin/sh\n[ "$*" = "-f left-thumb" ] || exit 2\n'
            'echo verified >> "$HOME/calls"\nexit "$STATUS"\n'
        )
        verify.chmod(0o700)
        (home / "notify-send").symlink_to("/bin/true")
        credentials = home / ".local/share/tpm-fido/credentials.json"
        denied, = run_host(binary, home, [create], status=1)
        assert not denied["success"] and denied["error"]["name"] == "NotAllowedError", denied
        assert not credentials.exists(), "stored a credential after failed verification"

        registered, rejected, signed = run_host(binary, home, [create, mismatch, get])
        assert registered["success"] and signed["success"], (registered, signed)
        assert not rejected["success"] and rejected["error"]["name"] == "TypeError", rejected
        assert registered["credential"]["rawId"] == signed["credential"]["rawId"]
        assert signed["credential"]["response"]["userHandle"] == "YQ=="
        assert base64.b64decode(signed["credential"]["response"]["signature"], validate=True)
        assert credentials.stat().st_mode & 0o777 == 0o600
        assert (home / "calls").read_text().splitlines() == ["verified"] * 3
    print("Native messaging registration, sign-in and rejection checks passed.")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "./tpm-fido")
