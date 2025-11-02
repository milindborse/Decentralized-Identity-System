# Decentralized Identity (DID) System

## Overview
A Flask-based web application demonstrating blockchain concepts for secure digital identity management. This is an educational/demonstration project that simulates a decentralized identity system using a local blockchain ledger.

## Features
- **DID Creation**: Generate unique decentralized identifiers with RSA cryptographic key pairs
- **Blockchain Ledger**: Simulated blockchain with proper hashing and chain validation
- **Credential Issuance**: Digitally sign verifiable credentials (e.g., "Verified Student")
- **Credential Verification**: Validate digital signatures and blockchain integrity
- **Admin Dashboard**: View all DIDs, credentials, and blockchain transparency

## Architecture
- **Backend**: Flask (Python) with cryptography library for RSA operations
- **Frontend**: HTML5, CSS3, Vanilla JavaScript
- **Storage**: JSON files (ledger.json, dids.json) for local data persistence
- **Blockchain**: SHA-256 hashing with previous hash linking for immutability

## Project Structure
```
.
├── app.py                 # Flask application with API routes
├── blockchain.py          # Blockchain ledger implementation
├── did_manager.py         # DID generation and credential management
├── templates/
│   └── index.html        # Main UI template
├── static/
│   ├── style.css         # Styling
│   └── script.js         # Frontend logic
└── data/                 # JSON storage (auto-created)
    ├── ledger.json       # Blockchain ledger
    └── dids.json         # DID registry
```

## How It Works

### 1. DID Creation
- User provides name
- System generates unique DID (format: did:example:{uuid})
- Creates RSA 2048-bit key pair (public/private keys)
- Stores DID data and adds block to blockchain

### 2. Credential Issuance
- Issuer selects their DID and subject DID
- Defines credential type and attributes
- System digitally signs credential with issuer's private key (RSA-PSS)
- Adds credential block to blockchain

### 3. Credential Verification
- User pastes credential JSON
- System verifies digital signature using issuer's public key
- Validates entire blockchain hash chain integrity
- Returns verification result and adds verification block

### 4. Admin Dashboard
- Displays all registered DIDs
- Shows all issued credentials
- Visualizes complete blockchain with hash chain
- Indicates chain validity status

## Blockchain Implementation
Each block contains:
- **index**: Sequential block number
- **timestamp**: Creation time
- **data**: Block payload (DID creation, credential, or verification)
- **previous_hash**: SHA-256 hash of previous block
- **hash**: SHA-256 hash of current block

Chain validation ensures:
- Each block's hash is correctly calculated
- Each block's previous_hash matches the prior block's hash
- Demonstrates immutability concept

## Security Notes

### For Demonstration/Educational Use Only
⚠️ **This is a demonstration system, NOT production-ready**:
- Private keys are stored unencrypted in JSON files for simplicity
- Uses local file storage instead of secure databases
- No authentication or access control
- Development server (not production WSGI server)

### Production Requirements Would Include:
- Encrypted key storage (hardware security modules, key management services)
- Proper authentication and authorization
- Secure database with access controls
- Production WSGI server (Gunicorn, uWSGI)
- HTTPS/TLS for all communications
- Key rotation and revocation mechanisms
- Audit logging

## Technologies
- **Python 3.11**: Backend language
- **Flask 3.1**: Web framework
- **cryptography 46.0**: RSA key generation and digital signatures
- **hashlib**: SHA-256 hashing for blockchain
- **JSON**: Local data persistence

## Recent Changes
- 2025-11-02: Initial implementation with blockchain, DID management, and complete UI

## User Preferences
None specified yet.
