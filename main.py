import base64
import json
import os
import time
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Root of Trust ---
# In a real deployment, this private key remains inside an HSM (FIPS 140-2 Level 3)
# ensuring it is never exposed to software or disk [3, 4].
private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
public_key = private_key.public_key()

class EncryptedEnvelope(BaseModel):
    enc_session_key: str
    iv: str
    ciphertext: str
    tag: str

@app.get("/public-key")
def get_public_key():
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {"public_key": pem.decode("utf-8")}

@app.post("/secure-gateway")
async def secure_gateway(envelope: EncryptedEnvelope):
    try:
        # 1. Decrypt Session Key (RSA-OAEP)
        # We recover the symmetric key from the client's encrypted envelope [5].
        enc_session_key = base64.b64decode(envelope.enc_session_key)
        session_key = private_key.decrypt(
            enc_session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # 2. Decrypt Request Payload (AES-256-GCM)
        aesgcm = AESGCM(session_key)
        req_iv = base64.b64decode(envelope.iv)
        req_ciphertext = base64.b64decode(envelope.ciphertext)
        req_tag = base64.b64decode(envelope.tag)
        
        # Validates integrity. If tag is invalid, this raises InvalidTag [6].
        decrypted_req = aesgcm.decrypt(req_iv, req_ciphertext + req_tag, None)
        request_data = json.loads(decrypted_req.decode("utf-8"))

        # --- 3. Process Business Logic (In Memory) ---
        # Logic is hidden from the network. We mock a sensitive financial response.
        if request_data.get("path") == "/balance":
            response_payload = {
                "status": "success", 
                "balance": 1000000, 
                "currency": "USD", 
                "timestamp": time.time()
            }
        else:
            response_payload = {"status": "error", "message": "Unknown Virtual Route"}

        # --- 4. Encrypt Response (Bidirectional Security) ---
        # We use the SAME session_key to encrypt the response, binding it to this session.
        # CRITICAL: We must generate a NEW unique IV for the response [2].
        res_iv = os.urandom(12) 
        response_bytes = json.dumps(response_payload).encode("utf-8")
        
        # Encrypts and appends the auth tag (AES-GCM behavior in cryptography lib)
        encrypted_response = aesgcm.encrypt(res_iv, response_bytes, None)
        
        # Split tag for transport consistency with frontend expectations
        res_ciphertext = encrypted_response[:-16]
        res_tag = encrypted_response[-16:]

        return {
            "iv": base64.b64encode(res_iv).decode("utf-8"),
            "ciphertext": base64.b64encode(res_ciphertext).decode("utf-8"),
            "tag": base64.b64encode(res_tag).decode("utf-8")
        }

    except Exception:
        # Return generic error to prevent Padding Oracle attacks [7].
        raise HTTPException(status_code=400, detail="Secure processing failed")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)