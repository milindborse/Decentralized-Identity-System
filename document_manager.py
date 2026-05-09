import json
import os
import uuid
import hashlib
from datetime import datetime
import requests

class DocumentManager:
    def __init__(self, documents_file='data/documents.json'):
        self.documents_file = documents_file
        self.documents = {}
        self._ensure_data_directory()
        self._load_documents()
        
        # Pinata API Configuration (can be set via environment variables)
        self.pinata_api_key = os.environ.get('PINATA_API_KEY', '')
        self.pinata_secret_key = os.environ.get('PINATA_SECRET_KEY', '')
        self.pinata_jwt = os.environ.get('PINATA_JWT', '')
        
        # Check if Pinata is configured
        self.pinata_available = bool(self.pinata_jwt or (self.pinata_api_key and self.pinata_secret_key))
        
        if self.pinata_available:
            print("✅ Pinata IPFS configured")
        else:
            print("⚠️  Pinata IPFS not configured. Set PINATA_JWT or PINATA_API_KEY/PINATA_SECRET_KEY environment variables.")

    def get_pinata_config_status(self):
        """Return sanitized Pinata configuration status for risk reporting."""
        return {
            "pinata_available": self.pinata_available,
            "using_jwt": bool(self.pinata_jwt),
            "using_api_keys": bool(self.pinata_api_key and self.pinata_secret_key),
            "missing_config": not self.pinata_available
        }

    def _ensure_data_directory(self):
        """Ensure data directory exists"""
        os.makedirs('data', exist_ok=True)
        os.makedirs('data/uploads', exist_ok=True)

    def _load_documents(self):
        """Load documents from JSON file"""
        if os.path.exists(self.documents_file):
            try:
                with open(self.documents_file, 'r') as f:
                    self.documents = json.load(f)
            except (json.JSONDecodeError, FileNotFoundError):
                self.documents = {}
                self._save_documents()
        else:
            self._save_documents()

    def _save_documents(self):
        """Save documents to JSON file"""
        with open(self.documents_file, 'w') as f:
            json.dump(self.documents, f, indent=2)

    def calculate_file_hash(self, file_content):
        """Calculate SHA-256 hash of file content"""
        sha256_hash = hashlib.sha256()
        sha256_hash.update(file_content)
        return sha256_hash.hexdigest()

    def upload_to_pinata(self, file_content, filename):
        """
        Upload file to IPFS via Pinata
        Returns CID (IPFS hash) on success, None on failure
        """
        if not self.pinata_available:
            print("⚠️  Pinata not configured. Skipping IPFS upload.")
            return None

        try:
            url = "https://api.pinata.cloud/pinning/pinFileToIPFS"
            
            # Prepare headers
            headers = {}
            if self.pinata_jwt:
                headers['Authorization'] = f'Bearer {self.pinata_jwt}'
            else:
                headers['pinata_api_key'] = self.pinata_api_key
                headers['pinata_secret_api_key'] = self.pinata_secret_key
            
            # Prepare file for upload
            files = {
                'file': (filename, file_content)
            }
            
            # Optional metadata
            pinata_metadata = json.dumps({
                'name': filename,
                'keyvalues': {
                    'uploaded_by': 'DIDChainSecure',
                    'timestamp': str(datetime.now())
                }
            })
            
            data = {
                'pinataMetadata': pinata_metadata,
                'pinataOptions': json.dumps({'cidVersion': 1})
            }
            
            response = requests.post(url, files=files, data=data, headers=headers, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                ipfs_hash = result.get('IpfsHash')
                print(f"📦 Document uploaded to IPFS via Pinata: {ipfs_hash}")
                return ipfs_hash
            else:
                print(f"❌ Pinata upload failed: {response.status_code} - {response.text}")
                return None
                
        except Exception as e:
            print(f"❌ Pinata upload error: {e}")
            return None

    def save_document(self, did_id, file_content, filename, document_type):
        """
        Save document metadata and upload to IPFS
        
        Args:
            did_id: The DID this document belongs to
            file_content: Raw file bytes
            filename: Original filename
            document_type: Type of document (PAN, Aadhaar, etc.)
            
        Returns:
            Document metadata dict or None on failure
        """
        try:
            # Generate unique document ID
            doc_id = f"doc:{uuid.uuid4()}"
            
            # Calculate file hash
            file_hash = self.calculate_file_hash(file_content)
            
            # Save file locally
            local_path = os.path.join('data', 'uploads', f"{doc_id}_{filename}")
            with open(local_path, 'wb') as f:
                f.write(file_content)
            
            # Upload to IPFS via Pinata
            ipfs_cid = self.upload_to_pinata(file_content, filename)
            
            # Create document metadata
            document_metadata = {
                "doc_id": doc_id,
                "did": did_id,
                "filename": filename,
                "document_type": document_type,
                "file_hash": file_hash,
                "ipfs_cid": ipfs_cid,
                "local_path": local_path,
                "file_size": len(file_content),
                "uploaded_at": str(datetime.now())
            }
            
            # Save to documents registry
            self.documents[doc_id] = document_metadata
            self._save_documents()
            
            print(f"✅ Document saved: {doc_id}")
            return document_metadata
            
        except Exception as e:
            print(f"❌ Error saving document: {e}")
            return None

    def get_document(self, doc_id):
        """Get document metadata by ID"""
        return self.documents.get(doc_id)

    def get_documents_by_did(self, did_id):
        """Get all documents for a specific DID"""
        return {
            doc_id: doc_data 
            for doc_id, doc_data in self.documents.items() 
            if doc_data.get('did') == did_id
        }

    def get_all_documents(self):
        """Get all documents with sanitized data for frontend"""
        sanitized_docs = {}
        for doc_id, doc_data in self.documents.items():
            sanitized_docs[doc_id] = {
                "doc_id": doc_data["doc_id"],
                "did": doc_data["did"],
                "filename": doc_data["filename"],
                "document_type": doc_data["document_type"],
                "file_hash": doc_data["file_hash"],
                "ipfs_cid": doc_data.get("ipfs_cid"),
                "file_size": doc_data.get("file_size", 0),
                "uploaded_at": doc_data["uploaded_at"]
            }
        return sanitized_docs

    def verify_document_integrity(self, doc_id, file_content):
        """
        Verify document integrity by comparing hashes
        
        Args:
            doc_id: Document ID
            file_content: File content to verify
            
        Returns:
            dict with verification result
        """
        doc = self.get_document(doc_id)
        if not doc:
            return {"valid": False, "reason": "Document not found"}
        
        calculated_hash = self.calculate_file_hash(file_content)
        stored_hash = doc.get("file_hash")
        
        if calculated_hash == stored_hash:
            return {
                "valid": True, 
                "reason": "Document integrity verified",
                "hash": calculated_hash
            }
        else:
            return {
                "valid": False, 
                "reason": "Document hash mismatch",
                "expected": stored_hash,
                "calculated": calculated_hash
            }

    def delete_document(self, doc_id):
        """Delete document metadata (keeps local file for safety)"""
        if doc_id in self.documents:
            del self.documents[doc_id]
            self._save_documents()
            return True
        return False