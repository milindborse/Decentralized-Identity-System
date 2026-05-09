import json
import os
import uuid
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, InvalidToken
import base64
import hashlib

# Optional IPFS support
IPFS_AVAILABLE = False
IPFS_CLIENT = None
IPFS_HTTP_FALLBACK = False
IPFS_API_URL = "http://127.0.0.1:5001"  # HTTP API for IPFS Desktop
try:
    import ipfshttpclient
    # don't mark IPFS_AVAILABLE True until we actually connect in _init_ipfs
except Exception:
    ipfshttpclient = None
    # We'll later try requests-based HTTP API fallback
    print("⚠️  ipfshttpclient not installed or couldn't be imported. HTTP fallback will be attempted if requests is available.")

# Try to import requests for HTTP API fallback
try:
    import requests
except Exception:
    requests = None
    # If neither ipfshttpclient nor requests are available, IPFS features will be disabled
    print("⚠️  requests library not installed. For IPFS HTTP fallback install: pip install requests")


class DIDManager:
    def __init__(self, dids_file='data/dids.json', key_encryption_secret=None):
        self.dids_file = dids_file
        self.dids = {}
        self.ipfs_client = None
        self.ipfs_http_available = False
        self.key_encryption_secret = key_encryption_secret or os.environ.get("KEY_ENCRYPTION_SECRET")
        self.fernet = self._build_fernet()
        self._ensure_data_directory()
        self._load_dids()
        self._migrate_plaintext_keys()
        self._init_ipfs()

    def _build_fernet(self):
        """Create a Fernet instance from app secret material for private-key encryption."""
        if not self.key_encryption_secret:
            return None

        digest = hashlib.sha256(self.key_encryption_secret.encode('utf-8')).digest()
        fernet_key = base64.urlsafe_b64encode(digest)
        return Fernet(fernet_key)

    def _encrypt_private_key(self, private_pem):
        if not self.fernet:
            return None
        return self.fernet.encrypt(private_pem.encode('utf-8')).decode('utf-8')

    def _decrypt_private_key(self, encrypted_pem):
        if not self.fernet:
            raise ValueError("Key encryption is not configured")
        try:
            return self.fernet.decrypt(encrypted_pem.encode('utf-8')).decode('utf-8')
        except InvalidToken as e:
            raise ValueError("Unable to decrypt private key with current KEY_ENCRYPTION_SECRET") from e

    def _migrate_plaintext_keys(self):
        """Encrypt legacy plaintext private keys already stored in dids.json."""
        if not self.fernet:
            return

        changed = False
        for did_data in self.dids.values():
            plaintext_key = did_data.get("private_key")
            encrypted_key = did_data.get("private_key_encrypted")
            if plaintext_key and not encrypted_key:
                did_data["private_key_encrypted"] = self._encrypt_private_key(plaintext_key)
                did_data["key_encryption"] = "fernet-v1"
                did_data.pop("private_key", None)
                changed = True

        if changed:
            self._save_dids()

    def _get_private_key_pem(self, did_data):
        """Return private key PEM from encrypted or legacy plaintext storage."""
        encrypted_key = did_data.get("private_key_encrypted")
        if encrypted_key:
            return self._decrypt_private_key(encrypted_key)

        plaintext_key = did_data.get("private_key")
        if plaintext_key:
            return plaintext_key

        raise ValueError("No private key available for DID")

    def get_key_protection_status(self):
        total = len(self.dids)
        encrypted = sum(1 for data in self.dids.values() if data.get("private_key_encrypted"))
        plaintext = sum(1 for data in self.dids.values() if data.get("private_key"))
        return {
            "encryption_configured": bool(self.fernet),
            "total_dids": total,
            "encrypted_keys": encrypted,
            "plaintext_keys": plaintext,
            "fully_protected": total == 0 or (encrypted == total and plaintext == 0)
        }

    def _ensure_data_directory(self):
        os.makedirs('data', exist_ok=True)

    def _init_ipfs(self):
        """Initialize IPFS client if available (tries ipfshttpclient then HTTP API fallback)."""
        global IPFS_AVAILABLE, IPFS_CLIENT, IPFS_HTTP_FALLBACK
        # First try to connect using ipfshttpclient if it's importable
        if ipfshttpclient is not None:
            try:
                # explicit HTTP address works on many setups
                self.ipfs_client = ipfshttpclient.connect('/ip4/127.0.0.1/tcp/5001/http')
                IPFS_AVAILABLE = True
                IPFS_CLIENT = self.ipfs_client
                print("✅ Connected to IPFS daemon via ipfshttpclient")
                return
            except Exception as e:
                # Some older ipfshttpclient versions or incompatible daemon versions may throw.
                # We'll fall back to HTTP API if requests are available.
                print(f"⚠️  ipfshttpclient connection failed: {e}")

        # Fallback: try the HTTP API via requests (works with IPFS Desktop)
        if requests is not None:
            try:
                # Issue a POST to /api/v0/version (must be POST) to check API availability
                resp = requests.post(f"{IPFS_API_URL}/api/v0/version", timeout=3)
                if resp.status_code in (200, 400):
                    # 200: version returned; 400 might be returned depending on method constraints but presence is enough
                    self.ipfs_http_available = True
                    IPFS_HTTP_FALLBACK = True
                    IPFS_AVAILABLE = True
                    print("✅ IPFS HTTP API is reachable at", IPFS_API_URL)
                    return
            except Exception as e:
                print(f"⚠️  IPFS HTTP API check failed: {e}")

        # If we reach here, IPFS is not available
        self.ipfs_client = None
        self.ipfs_http_available = False
        IPFS_AVAILABLE = False
        print("⚠️  IPFS daemon not available. IPFS features disabled. Start IPFS Desktop or daemon to enable.")


    def _load_dids(self):
        if os.path.exists(self.dids_file):
            try:
                with open(self.dids_file, 'r') as f:
                    self.dids = json.load(f)
            except (json.JSONDecodeError, FileNotFoundError):
                self.dids = {}
                self._save_dids()
        else:
            self._save_dids()

    def _save_dids(self):
        with open(self.dids_file, 'w') as f:
            json.dump(self.dids, f, indent=2)

    def upload_to_ipfs(self, data):
        """Upload DID data to IPFS and return hash (CID) or None on failure.

        This function will:
        - Use ipfshttpclient if connected
        - Otherwise use HTTP API (requests) fallback if available
        - Return the CID string on success, or None on failure
        """
        # If ipfshttpclient is connected, use that
        if self.ipfs_client:
            try:
                # ipfshttpclient has multiple helper methods; try add_json if available
                if hasattr(self.ipfs_client, "add_json"):
                    result = self.ipfs_client.add_json(data)
                    # add_json returns CID
                    ipfs_hash = result
                    print(f"📦 Uploaded to IPFS (client.add_json): {ipfs_hash}")
                    return ipfs_hash
                else:
                    # Generic add: write JSON to bytes and add via add_bytes
                    json_bytes = json.dumps(data).encode('utf-8')
                    result = self.ipfs_client.add_bytes(json_bytes)
                    print(f"📦 Uploaded to IPFS (client.add_bytes): {result}")
                    return result
            except Exception as e:
                print(f"❌ IPFS upload (ipfshttpclient) failed: {e}")
                # fall through to HTTP fallback if available

        # If HTTP fallback is available, use it via requests
        if self.ipfs_http_available and requests is not None:
            try:
                # Prepare file payload - API expects multipart form 'file'
                files = {
                    'file': ('data.json', json.dumps(data), 'application/json')
                }
                resp = requests.post(f"{IPFS_API_URL}/api/v0/add", files=files, timeout=10)
                if resp.ok:
                    resp_json = resp.json()
                    ipfs_hash = resp_json.get('Hash') or resp_json.get('Hash'.lower())
                    print(f"📦 Uploaded to IPFS via HTTP API: {ipfs_hash}")
                    return ipfs_hash
                else:
                    # IPFS API sometimes returns plain text; try to parse
                    try:
                        resp_json = resp.json()
                        ipfs_hash = resp_json.get('Hash')
                        print(f"📦 Uploaded to IPFS via HTTP API (parsed): {ipfs_hash}")
                        return ipfs_hash
                    except Exception:
                        print(f"❌ IPFS HTTP API returned non-OK status: {resp.status_code} - {resp.text}")
                        return None
            except Exception as e:
                print(f"❌ IPFS HTTP upload failed: {e}")
                return None

        # If neither method available, return None
        print("⚠️  No IPFS client or HTTP API available to upload data.")
        return None

    def upload_credential_to_ipfs(self, credential):
        """Upload credential to IPFS and return CID/hash or None."""
        # Use ipfs client if available
        if self.ipfs_client:
            try:
                if hasattr(self.ipfs_client, "add_json"):
                    result = self.ipfs_client.add_json(credential)
                    print(f"📦 Credential uploaded to IPFS (client.add_json): {result}")
                    return result
                else:
                    json_bytes = json.dumps(credential).encode('utf-8')
                    result = self.ipfs_client.add_bytes(json_bytes)
                    print(f"📦 Credential uploaded to IPFS (client.add_bytes): {result}")
                    return result
            except Exception as e:
                print(f"❌ IPFS credential upload (ipfshttpclient) failed: {e}")
                # fall back to HTTP API

        # HTTP API fallback
        if self.ipfs_http_available and requests is not None:
            try:
                files = {'file': ('credential.json', json.dumps(credential), 'application/json')}
                resp = requests.post(f"{IPFS_API_URL}/api/v0/add", files=files, timeout=10)
                if resp.ok:
                    rj = resp.json()
                    cid = rj.get('Hash')
                    print(f"📦 Credential uploaded to IPFS via HTTP API: {cid}")
                    return cid
                else:
                    try:
                        rj = resp.json()
                        cid = rj.get('Hash')
                        print(f"📦 Credential uploaded to IPFS via HTTP API (parsed): {cid}")
                        return cid
                    except Exception:
                        print(f"❌ IPFS HTTP credential upload returned non-OK: {resp.status_code}")
                        return None
            except Exception as e:
                print(f"❌ IPFS HTTP credential upload failed: {e}")
                return None

        print("⚠️  No IPFS available to upload credential.")
        return None

    def retrieve_from_ipfs(self, ipfs_hash):
        """Retrieve data from IPFS. Returns Python object (parsed JSON) or raw bytes, or None on failure."""
        # If ipfshttpclient available, use get_json or cat
        if self.ipfs_client:
            try:
                if hasattr(self.ipfs_client, "get_json"):
                    data = self.ipfs_client.get_json(ipfs_hash)
                    return data
                else:
                    # fallback to cat (returns bytes)
                    data_bytes = self.ipfs_client.cat(ipfs_hash)
                    try:
                        return json.loads(data_bytes.decode('utf-8'))
                    except Exception:
                        return data_bytes
            except Exception as e:
                print(f"❌ IPFS retrieval (ipfshttpclient) failed: {e}")

        # HTTP API fallback (use gateway or api/v0/cat)
        if self.ipfs_http_available and requests is not None:
            try:
                # Prefer API cat endpoint
                resp = requests.post(f"{IPFS_API_URL}/api/v0/cat?arg={ipfs_hash}", timeout=10)
                if resp.ok:
                    # try parse as json
                    try:
                        return resp.json()
                    except Exception:
                        return resp.content
                else:
                    # As a fallback, try public gateway (may be slow)
                    gw = f"https://ipfs.io/ipfs/{ipfs_hash}"
                    resp2 = requests.get(gw, timeout=10)
                    if resp2.ok:
                        try:
                            return resp2.json()
                        except Exception:
                            return resp2.content
                    else:
                        print(f"❌ Failed to retrieve from gateway: {resp2.status_code}")
                        return None
            except Exception as e:
                print(f"❌ IPFS HTTP retrieval failed: {e}")
                return None

        print("⚠️  No IPFS available to retrieve data.")
        return None

    def generate_did(self, name):
        did_id = f"did:example:{uuid.uuid4()}"

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )

        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

        did_data = {
            "did": did_id,
            "name": name,
            "public_key": public_pem,
            "created_at": str(datetime.now()),
            "credentials": []
        }

        if self.fernet:
            did_data["private_key_encrypted"] = self._encrypt_private_key(private_pem)
            did_data["key_encryption"] = "fernet-v1"
        else:
            # Legacy fallback if encryption is not configured.
            did_data["private_key"] = private_pem

        # Save locally first
        self.dids[did_id] = did_data
        self._save_dids()

        # Try upload DID document to IPFS (non-blocking)
        try:
            ipfs_hash = self.upload_to_ipfs({
                "did": did_id,
                "name": name,
                "public_key": public_pem,
                "created_at": did_data["created_at"]
            })
            if ipfs_hash:
                # Add ipfs_hash to stored DID metadata (do not remove existing fields)
                self.dids[did_id]["ipfs_hash"] = ipfs_hash
                self._save_dids()
        except Exception as e:
            # Keep core flow unaffected if IPFS fails
            print(f"⚠️  IPFS upload during DID creation failed: {e}")

        return {
            "did": did_id,
            "name": name,
            "public_key": public_pem,
            "created_at": did_data["created_at"]
        }

    def get_did(self, did_id):
        return self.dids.get(did_id)

    def get_all_dids(self):
        return {
            did_id: {
                "did": data["did"],
                "name": data["name"],
                "public_key": data["public_key"],
                "created_at": data["created_at"],
                "credentials_count": len(data.get("credentials", []))
            }
            for did_id, data in self.dids.items()
        }

    def issue_credential(self, issuer_did, subject_did, credential_type, attributes):
        if issuer_did not in self.dids or subject_did not in self.dids:
            return None

        issuer_data = self.dids[issuer_did]

        credential_id = f"vc:{uuid.uuid4()}"
        credential = {
            "id": credential_id,
            "type": credential_type,
            "issuer": issuer_did,
            "subject": subject_did,
            "attributes": attributes,
            "issued_at": str(datetime.now())
        }

        credential_json = json.dumps(credential, sort_keys=True)

        private_pem = self._get_private_key_pem(issuer_data)

        loaded_key = serialization.load_pem_private_key(
            private_pem.encode('utf-8'),
            password=None,
            backend=default_backend()
        )

        if not isinstance(loaded_key, rsa.RSAPrivateKey):
            raise ValueError("Expected RSA private key")

        private_key = loaded_key

        signature = private_key.sign(
            credential_json.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        signature_b64 = base64.b64encode(signature).decode('utf-8')

        signed_credential = {
            **credential,
            "signature": signature_b64
        }

        if subject_did in self.dids:
            self.dids[subject_did]["credentials"].append(signed_credential)
            self._save_dids()

        # Try to upload credential to IPFS (non-blocking)
        try:
            ipfs_hash = self.upload_credential_to_ipfs(signed_credential)
            if ipfs_hash:
                # attach ipfs_hash to the credential stored under subject DID (and optionally issuer)
                # find the credential we just appended and add ipfs_hash
                for cred in self.dids[subject_did]["credentials"]:
                    if cred.get("id") == signed_credential.get("id"):
                        cred["ipfs_hash"] = ipfs_hash
                        break
                self._save_dids()
                # also include ipfs_hash in returned object
                signed_credential["ipfs_hash"] = ipfs_hash
        except Exception as e:
            print(f"⚠️  IPFS upload during credential issuance failed: {e}")

        return signed_credential

    def verify_credential(self, credential):
        """
        Verify credential signature.
        
        CRITICAL FIX: Only verify the fields that were signed during issuance.
        The signature is created from: id, type, issuer, subject, attributes, issued_at
        
        Fields added AFTER signing (like ipfs_hash) must NOT be included in verification.
        """
        try:
            if "signature" not in credential or "issuer" not in credential:
                return {"valid": False, "reason": "Missing signature or issuer"}

            issuer_did = credential["issuer"]
            if issuer_did not in self.dids:
                return {"valid": False, "reason": "Issuer DID not found"}

            issuer_data = self.dids[issuer_did]
            loaded_public_key = serialization.load_pem_public_key(
                issuer_data['public_key'].encode('utf-8'),
                backend=default_backend()
            )

            if not isinstance(loaded_public_key, rsa.RSAPublicKey):
                raise ValueError("Expected RSA public key")

            public_key = loaded_public_key

            signature = base64.b64decode(credential["signature"])

            # CRITICAL FIX: Only include the exact fields that were signed
            # During issuance (line 330-336), these fields were signed:
            # - id, type, issuer, subject, attributes, issued_at
            # 
            # Fields added AFTER signing (ipfs_hash, etc.) must be EXCLUDED
            
            signed_fields = ["id", "type", "issuer", "subject", "attributes", "issued_at"]
            credential_copy = {}
            
            for field in signed_fields:
                if field in credential:
                    credential_copy[field] = credential[field]
            
            # This JSON must match exactly what was signed during issuance
            credential_json = json.dumps(credential_copy, sort_keys=True)

            public_key.verify(
                signature,
                credential_json.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

            return {"valid": True, "reason": "Credential signature is valid"}

        except Exception as e:
            return {"valid": False, "reason": f"Verification failed: {str(e)}"}

    def get_all_credentials(self):
        all_credentials = []
        for did_id, did_data in self.dids.items():
            for credential in did_data.get("credentials", []):
                all_credentials.append(credential)
        return all_credentials