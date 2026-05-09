# 🔗 SoverinID - Blockchain Identity System

A modern, full-featured decentralized identity (DID) management system built with Flask, blockchain technology, and cryptographic security.

## ✨ Features

### Core Functionality
- **🆔 DID Creation** - Generate unique decentralized identifiers with RSA-2048 key pairs
- **🎫 Credential Issuance** - Issue digitally signed verifiable credentials
- **✅ Credential Verification** - Validate signatures and blockchain integrity
- **🔗 Blockchain Ledger** - Immutable transaction history with SHA-256 hashing
- **📊 Live Dashboard** - Real-time statistics and blockchain status

### Advanced Features
- **📱 QR Code Generation** - Scannable QR codes for each DID
- **☁️ IPFS Integration** - Distributed storage for DID metadata (optional)
- **🎨 Modern UI** - Beautiful Bootstrap 5 interface with animations
- **📈 Live Stats** - Auto-updating blockchain statistics
- **🔍 Blockchain Explorer** - Visual ledger with collapsible block details
- **🌐 Responsive Design** - Works on desktop, tablet, and mobile
- **🛡️ Risk Command Center** - Live risk register with severity-based scoring
- **🧪 Tamper Attack Simulation** - Credential/document tamper demos with detection proof
- **🔐 Config Risk Guard** - Runtime checks for insecure/default secrets and missing env config
- **🔑 Encrypted Key Storage** - DID private keys encrypted at rest using Fernet

## 🚀 Quick Start

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)
- Optional: IPFS daemon (for distributed storage)

### Installation

1. **Clone the repository**
```bash
git clone <your-repo-url>
cd didchainsecure
```

2. **Install dependencies**
```bash
pip install -r requirements.txt
```

3. **Run the application**
```bash
python app.py
```

### Security Configuration (Recommended)

Create environment variables before running in production/demo:

```bash
SESSION_SECRET=<long-random-secret>
KEY_ENCRYPTION_SECRET=<different-long-random-secret>
PINATA_JWT=<optional-jwt>
PINATA_API_KEY=<optional-api-key>
PINATA_SECRET_KEY=<optional-secret-key>
```

You can start from `.env.example`.

4. **Access the web interface**
```
http://localhost:5000
```

## 📦 Project Structure

```
didchainsecure/
│
├── app.py                      # Flask application with API routes
├── blockchain.py               # Blockchain implementation
├── did_manager.py              # DID and credential management
├── requirements.txt            # Python dependencies
│
├── templates/
│   ├── index.html             # Main dashboard
│   ├── ledger.html            # Blockchain visualization
│   └── verify.html            # DID verification with QR codes
│
├── static/
│   ├── style.css              # Modern styling
│   └── script.js              # Frontend logic
│
└── data/                      # Auto-created storage
    ├── ledger.json            # Blockchain ledger
    └── dids.json              # DID registry
```

## 🎯 Usage Guide

### 1. Create a DID
- Click "Create New DID" on the homepage
- Enter a name
- System generates:
  - Unique DID (format: `did:example:{uuid}`)
  - RSA-2048 key pair
  - QR code for verification
  - Blockchain record

### 2. Issue a Credential
- Click "Issue Credential"
- Select issuer and subject DIDs
- Enter credential type (e.g., "Verified Student")
- Add attributes in JSON format:
```json
{
  "university": "VIIT",
  "year": "2027",
  "major": "Computer Science"
}
```
- Credential is digitally signed and recorded on blockchain

### 3. Verify a Credential
- Click "Verify Credential"
- Paste the credential JSON
- System validates:
  - Digital signature using issuer's public key
  - Blockchain integrity
  - Returns verification status

### 4. View Blockchain
- Navigate to "View Ledger"
- Explore all blocks with:
  - Block index and hash
  - Previous block hash
  - Transaction data
  - Timestamp
  - IPFS hash (if available)

### 5. Verify DIDs
- Navigate to "Verify Identity"
- View all registered DIDs with:
  - Name and creation date
  - QR code for scanning
  - Public key
  - Credential count

## 🔧 Optional: IPFS Setup

To enable distributed storage:

1. **Install IPFS**
```bash
# macOS
brew install ipfs

# Ubuntu/Debian
wget https://dist.ipfs.io/go-ipfs/v0.14.0/go-ipfs_v0.14.0_linux-amd64.tar.gz
tar -xvzf go-ipfs_v0.14.0_linux-amd64.tar.gz
cd go-ipfs
sudo bash install.sh
```

2. **Initialize and start IPFS daemon**
```bash
ipfs init
ipfs daemon
```

3. **Restart your Flask application**
```bash
python app.py
```

Now DID metadata and credentials will be stored on IPFS with hashes recorded on the blockchain!

## 🎨 Features Breakdown

### Live Statistics Dashboard
- **Total Blocks** - Complete blockchain size
- **Registered DIDs** - Number of identities created
- **Issued Credentials** - Total verifiable credentials
- **Last Update** - Most recent blockchain activity
- **Chain Status** - Real-time validation indicator

### Blockchain Visualization
- Color-coded block types (Genesis, DID Creation, Credential Issuance, Verification)
- Expandable block data with JSON formatting
- Hash chain visualization showing block connections
- IPFS hash display when available

### QR Code System
- Auto-generated for each DID
- Base64 encoded PNG images
- Scannable with any QR reader
- Contains full DID identifier

## 🔒 Security Notes

### For Development/Educational Use
This system demonstrates blockchain and cryptographic concepts. For production use, implement:

- **Encrypted Key Storage** - Use HSMs or secure key management services
- **Authentication System** - Add user login and access controls
- **Database Security** - Replace JSON files with encrypted databases
- **HTTPS/TLS** - Secure all communications
- **Key Rotation** - Implement periodic key updates
- **Audit Logging** - Track all security-relevant events
- **Rate Limiting** - Prevent abuse and DoS attacks

## 🛠️ Technology Stack

- **Backend**: Flask 3.1.0 (Python web framework)
- **Cryptography**: cryptography 46.0.0 (RSA key generation, digital signatures)
- **Blockchain**: Custom implementation with SHA-256 hashing
- **QR Codes**: qrcode 8.0 with PIL
- **IPFS**: ipfshttpclient 0.8.0a2 (optional)
- **Frontend**: Bootstrap 5, Vanilla JavaScript
- **Storage**: JSON files (development), easily adaptable to PostgreSQL/MongoDB

## 📊 API Endpoints

### Core Routes
- `GET /` - Main dashboard
- `GET /ledger` - Blockchain visualization
- `GET /verify` - DID verification page

### API Endpoints
- `POST /api/create-did` - Create new DID
- `POST /api/issue-credential` - Issue credential
- `POST /api/verify-credential` - Verify credential
- `GET /api/stats` - Get live statistics
- `GET /api/get-dids` - List all DIDs
- `GET /api/dashboard` - Dashboard data
- `GET /api/qr-code/<did_id>` - Generate QR code

## 🎓 Educational Value

This project demonstrates:
- **Blockchain Fundamentals** - Block structure, hashing, chain validation
- **Public Key Cryptography** - RSA key pairs, digital signatures
- **Decentralized Identity** - W3C DID concepts
- **Verifiable Credentials** - Digital credential issuance and verification
- **Distributed Storage** - IPFS integration
- **Full-Stack Development** - Flask backend, modern frontend

## 🐛 Troubleshooting

### IPFS Connection Failed
- Ensure IPFS daemon is running: `ipfs daemon`
- Check IPFS API is accessible: `http://localhost:5001`
- Application works without IPFS (optional feature)

### JSON Decode Errors
- Delete `data/` folder to reset
- Application will recreate with genesis block

### Port Already in Use
- Change port in `app.py`: `app.run(port=5001)`
- Or kill existing process: `lsof -ti:5000 | xargs kill`

## 📝 License

This project is for educational purposes. Use at your own risk in production environments.

## 🤝 Contributing

Contributions welcome! Areas for enhancement:
- Multi-signature credentials
- Credential revocation system
- Zero-knowledge proofs
- Mobile application
- Performance optimizations
- Additional blockchain consensus mechanisms

## 📧 Support

For issues or questions, please open a GitHub issue or contact the development team.

---

**Built with using Flask, Blockchain, and Modern Web Technologies**