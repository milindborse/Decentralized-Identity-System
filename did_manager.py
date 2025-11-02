import json
import os
import uuid
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import base64


class DIDManager:
    def __init__(self, dids_file='data/dids.json'):
        self.dids_file = dids_file
        self.dids = {}
        self._ensure_data_directory()
        self._load_dids()

    def _ensure_data_directory(self):
        os.makedirs('data', exist_ok=True)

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
            "private_key": private_pem,
            "created_at": str(datetime.now()),
            "credentials": []
        }
        
        self.dids[did_id] = did_data
        self._save_dids()
        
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
        
        loaded_key = serialization.load_pem_private_key(
            issuer_data['private_key'].encode('utf-8'),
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
        
        return signed_credential

    def verify_credential(self, credential):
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
            
            credential_copy = {k: v for k, v in credential.items() if k != "signature"}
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
