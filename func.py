import io
import fdk
import json
import base64
import tempfile
import jwt     # pip install PyJWT

from fdk import response
from cryptography.hazmat.primitives.serialization import pkcs12


PFX_BASE64 = """ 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
CAA= """


def write_pfx_to_temp():
    pfx_bytes = base64.b64decode(PFX_BASE64)
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pfx")
    temp_file.write(pfx_bytes)
    temp_file.close()
    return temp_file.name


def load_private_key(pfx_path, password):
    with open(pfx_path, "rb") as f:
        pfx_data = f.read()

    private_key, certificate, _ = pkcs12.load_key_and_certificates(
        pfx_data, password.encode()
    )
    return private_key, certificate


def sign_jwt(private_key, payload, certificate=None):
    """
    Sign JWT with RSA SHA256 (RS256)
    certificate is optional (if you want x5c header)
    """

    headers = {
        "alg": "RS256",
        "typ": "JWT",
    }

    # include certificate in header if desired
    if certificate:
        b64 = base64.b64encode(certificate.public_bytes()).decode()
        headers["x5c"] = [b64]

    token = jwt.encode(
        payload,
        private_key,
        algorithm="RS256",
        headers=headers
    )
    return token


def handler(ctx, data: io.BytesIO = None):
    try:
        body = json.loads(data.getvalue().decode("utf-8"))
    except:
        return response.Response(
            ctx,
            response_data=json.dumps({"error": "Invalid JSON"}),
            status_code=400
        )

    pfx_path = write_pfx_to_temp()
    password = "Saudi@@2025"

    if "payload" not in body:
        return response.Response(
            ctx,
            response_data=json.dumps({"error": "Missing payload"}),
            status_code=400
        )

    private_key, certificate = load_private_key(pfx_path, password)

    jwt_token = sign_jwt(private_key, body["payload"], certificate)

    return response.Response(
        ctx,
        response_data=json.dumps({"jwt": jwt_token}),
        headers={"Content-Type": "application/json"},
        status_code=200
    )
