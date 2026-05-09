from flask import Flask, render_template, request, jsonify, url_for, redirect, session, flash, send_from_directory, make_response
from blockchain import Blockchain
from did_manager import DIDManager
from document_manager import DocumentManager  # NEW: Import DocumentManager
from risk_manager import RiskManager
import os
import qrcode
import io
import base64
from datetime import datetime
from datetime import timedelta
from functools import wraps
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
DEFAULT_SESSION_SECRET = 'dev-secret-key-change-in-production'
app.secret_key = os.environ.get('SESSION_SECRET', DEFAULT_SESSION_SECRET)

blockchain = Blockchain()
did_manager = DIDManager(key_encryption_secret=os.environ.get('KEY_ENCRYPTION_SECRET', app.secret_key))
document_manager = DocumentManager()  # NEW: Initialize DocumentManager
risk_manager = RiskManager()

# Database configuration
DATABASE = 'users.db'

# File upload configuration
ALLOWED_EXTENSIONS = {'pdf', 'jpg', 'jpeg', 'png', 'doc', 'docx'}
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB

def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ===========================
# Database Functions
# ===========================

def get_db():
    """Get database connection"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database with users table"""
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

# Initialize database on startup
with app.app_context():
    init_db()
    print("✅ Database initialized successfully!")

# ===========================
# Authentication Decorator
# ===========================

def login_required(f):
    """Decorator to require login for routes"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ===========================
# Authentication Routes
# ===========================

@app.route('/')
def index():
    """Redirect to login if not authenticated, otherwise to home"""
    if 'user_id' in session:
        return redirect(url_for('home'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page and authentication"""
    if 'user_id' in session:
        return redirect(url_for('home'))
    
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email')
        password = data.get('password')
        client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        
        if not email or not password:
            return jsonify({"success": False, "error": "Email and password are required"}), 400

        auth_state = get_auth_risk_state(email=email)
        if auth_state.get('lockout_active'):
            risk_manager.record_event(
                event_type="auth_lockout",
                severity="high",
                summary="Login blocked due to repeated failed attempts",
                details={
                    "email": email,
                    "ip": client_ip,
                    "failed_attempts": auth_state.get('failed_attempts', 0)
                }
            )
            return jsonify({
                "success": False,
                "error": "Account is temporarily protected due to repeated failed logins. Try again in a few minutes.",
                "mitigation_steps": [
                    "Verify account ownership and reset password if needed.",
                    "Review activity logs for unfamiliar access attempts.",
                    "Rotate SESSION_SECRET if you suspect session theft."
                ]
            }), 429
        
        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        conn.close()
        
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['user_email'] = user['email']
            return jsonify({"success": True, "message": "Login successful"})
        else:
            risk_manager.record_event(
                event_type="auth_failure",
                severity="medium",
                summary="Failed login attempt detected",
                details={
                    "email": email,
                    "ip": client_ip
                }
            )
            return jsonify({"success": False, "error": "Invalid email or password"}), 401
    
    return render_template('index.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    """Signup page and user registration"""
    if 'user_id' in session:
        return redirect(url_for('home'))
    
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email')
        password = data.get('password')
        confirm_password = data.get('confirm_password')
        
        # Validation
        if not email or not password or not confirm_password:
            return jsonify({"success": False, "error": "All fields are required"}), 400
        
        if password != confirm_password:
            return jsonify({"success": False, "error": "Passwords do not match"}), 400
        
        if len(password) < 6:
            return jsonify({"success": False, "error": "Password must be at least 6 characters"}), 400
        
        # Check if user already exists
        conn = get_db()
        existing_user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        
        if existing_user:
            conn.close()
            return jsonify({"success": False, "error": "Email already registered"}), 400
        
        # Create new user
        password_hash = generate_password_hash(password)
        try:
            conn.execute('INSERT INTO users (email, password_hash) VALUES (?, ?)', 
                        (email, password_hash))
            conn.commit()
            conn.close()
            return jsonify({"success": True, "message": "Account created successfully"})
        except Exception as e:
            conn.close()
            return jsonify({"success": False, "error": str(e)}), 500
    
    return render_template('signup.html')

@app.route('/logout')
def logout():
    """Logout user and clear session"""
    session.clear()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('login'))


@app.route('/sw.js')
def service_worker():
    """Serve Service Worker with root scope for actionable notifications."""
    response = make_response(send_from_directory(app.root_path, 'sw.js'))
    response.headers['Content-Type'] = 'application/javascript'
    response.headers['Service-Worker-Allowed'] = '/'
    return response

# ===========================
# Protected Pages
# ===========================

@app.route('/home')
@login_required
def home():
    """Home page - accessible after login"""
    return render_template('home.html', user_email=session.get('user_email'))

@app.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard - moved from index.html"""
    return render_template('dashboard.html', user_email=session.get('user_email'))

@app.route('/ledger')
@login_required
def ledger_view():
    """Display blockchain ledger visualization"""
    chain = blockchain.get_chain()
    chain_valid = blockchain.is_chain_valid()
    return render_template('ledger.html', blockchain=chain, chain_valid=chain_valid)

@app.route('/verify')
@login_required
def verify_view():
    """Display DID verification page with QR codes"""
    all_dids = did_manager.get_all_dids()
    return render_template('verify.html', dids=all_dids)

@app.route('/did/<did_id>')
@login_required
def did_details(did_id):
    """Display details for a specific DID (for QR code scanning)"""
    did_info = did_manager.get_did(did_id)
    if not did_info:
        return render_template('did_not_found.html', did_id=did_id), 404
    return render_template('did_details.html', did=did_info)

# ===========================
# API Endpoints (All Protected)
# ===========================

@app.route('/api/stats', methods=['GET'])
@login_required
def get_stats():
    """Get live blockchain statistics"""
    try:
        chain = blockchain.get_chain()
        all_dids = did_manager.get_all_dids()
        all_credentials = did_manager.get_all_credentials()
        all_documents = document_manager.get_all_documents()  # NEW: Include documents
        
        # Calculate statistics
        total_blocks = len(chain)
        total_dids = len(all_dids)
        total_credentials = len(all_credentials)
        total_documents = len(all_documents)  # NEW
        chain_valid = blockchain.is_chain_valid()
        
        # Get last block timestamp
        last_update = chain[-1]['timestamp'] if chain else "N/A"
        
        # Count block types
        block_types = {}
        for block in chain:
            block_type = block['data'].get('type', 'unknown')
            block_types[block_type] = block_types.get(block_type, 0) + 1
        
        return jsonify({
            "success": True,
            "stats": {
                "total_blocks": total_blocks,
                "total_dids": total_dids,
                "total_credentials": total_credentials,
                "total_documents": total_documents,  # NEW
                "chain_valid": chain_valid,
                "last_update": last_update,
                "block_types": block_types
            }
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/create-did', methods=['POST'])
@login_required
def create_did():
    try:
        data = request.get_json()
        name = data.get('name')
        
        if not name:
            return jsonify({"error": "Name is required"}), 400
        
        did_info = did_manager.generate_did(name)
        
        block_data = {
            "type": "did_creation",
            "did": did_info["did"],
            "name": name,
            "public_key": did_info["public_key"],
            "user_email": session.get('user_email')
        }
        
        # Add IPFS hash if available
        ipfs_hash = did_manager.upload_to_ipfs(did_info)
        if ipfs_hash:
            block_data["ipfs_hash"] = ipfs_hash
        
        block = blockchain.add_block(block_data)
        
        # Generate QR code with proper URL
        qr_code = generate_qr_code_with_url(did_info["did"])
        
        return jsonify({
            "success": True,
            "did": did_info["did"],
            "name": name,
            "public_key": did_info["public_key"],
            "qr_code": qr_code,
            "block": block,
            "ipfs_hash": ipfs_hash
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/issue-credential', methods=['POST'])
@login_required
def issue_credential():
    try:
        data = request.get_json()
        issuer_did = data.get('issuer_did')
        subject_did = data.get('subject_did')
        credential_type = data.get('credential_type')
        attributes = data.get('attributes', {})
        
        if not all([issuer_did, subject_did, credential_type]):
            return jsonify({"error": "Missing required fields"}), 400
        
        credential = did_manager.issue_credential(
            issuer_did, subject_did, credential_type, attributes
        )
        
        if not credential:
            return jsonify({"error": "Failed to issue credential. Check if DIDs exist."}), 400
        
        block_data = {
            "type": "credential_issuance",
            "credential_id": credential["id"],
            "issuer": issuer_did,
            "subject": subject_did,
            "credential_type": credential_type,
            "attributes": attributes,
            "user_email": session.get('user_email')
        }
        
        # Add IPFS hash for credential
        ipfs_hash = did_manager.upload_credential_to_ipfs(credential)
        if ipfs_hash:
            block_data["ipfs_hash"] = ipfs_hash
        
        block = blockchain.add_block(block_data)
        
        return jsonify({
            "success": True,
            "credential": credential,
            "block": block,
            "ipfs_hash": ipfs_hash
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/verify-credential', methods=['POST'])
@login_required
def verify_credential():
    try:
        data = request.get_json()
        credential = data.get('credential')
        
        if not credential:
            return jsonify({"error": "Credential is required"}), 400
        
        verification_result = did_manager.verify_credential(credential)
        
        chain_valid = blockchain.is_chain_valid()
        
        block_data = {
            "type": "credential_verification",
            "credential_id": credential.get("id"),
            "verification_result": verification_result["valid"],
            "chain_valid": chain_valid,
            "user_email": session.get('user_email')
        }
        
        block = blockchain.add_block(block_data)
        
        return jsonify({
            "success": True,
            "verification": verification_result,
            "chain_valid": chain_valid,
            "block": block
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/dashboard', methods=['GET'])
@login_required
def get_dashboard():
    try:
        all_dids = did_manager.get_all_dids()
        all_credentials = did_manager.get_all_credentials()
        chain = blockchain.get_chain()
        chain_valid = blockchain.is_chain_valid()
        
        return jsonify({
            "dids": all_dids,
            "credentials": all_credentials,
            "blockchain": chain,
            "chain_valid": chain_valid,
            "total_blocks": len(chain)
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/get-dids', methods=['GET'])
@login_required
def get_dids():
    try:
        all_dids = did_manager.get_all_dids()
        return jsonify({"dids": all_dids})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/qr-code/<path:did_id>')
@login_required
def get_qr_code(did_id):
    """Generate QR code for a specific DID"""
    try:
        qr_code = generate_qr_code_with_url(did_id)
        return jsonify({
            "success": True,
            "qr_code": qr_code,
            "did": did_id
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ===========================
# NEW: Document Upload Endpoints
# ===========================

@app.route('/api/upload-document', methods=['POST'])
@login_required
def upload_document():
    """
    Upload document for a specific DID
    Expects: multipart/form-data with 'file', 'did_id', and 'document_type'
    """
    try:
        # Check if file is present
        if 'file' not in request.files:
            return jsonify({"error": "No file provided"}), 400
        
        file = request.files['file']
        did_id = request.form.get('did_id')
        document_type = request.form.get('document_type')
        
        # Validation
        if not did_id or not document_type:
            return jsonify({"error": "DID and document type are required"}), 400
        
        if file.filename == '':
            return jsonify({"error": "No file selected"}), 400
        
        # Verify DID exists
        did_info = did_manager.get_did(did_id)
        if not did_info:
            return jsonify({"error": "DID not found"}), 404
        
        # Check file extension
        if not allowed_file(file.filename):
            return jsonify({
                "error": f"File type not allowed. Allowed types: {', '.join(ALLOWED_EXTENSIONS)}"
            }), 400
        
        # Read file content
        file_content = file.read()
        
        # Check file size
        if len(file_content) > MAX_FILE_SIZE:
            return jsonify({"error": "File size exceeds 10MB limit"}), 400
        
        # Secure filename
        filename = secure_filename(file.filename)
        
        # Save document
        document_metadata = document_manager.save_document(
            did_id=did_id,
            file_content=file_content,
            filename=filename,
            document_type=document_type
        )
        
        if not document_metadata:
            return jsonify({"error": "Failed to save document"}), 500
        
        # Add to blockchain
        block_data = {
            "type": "document_upload",
            "doc_id": document_metadata["doc_id"],
            "did": did_id,
            "document_type": document_type,
            "file_hash": document_metadata["file_hash"],
            "ipfs_cid": document_metadata.get("ipfs_cid"),
            "filename": filename,
            "user_email": session.get('user_email')
        }
        
        block = blockchain.add_block(block_data)
        
        return jsonify({
            "success": True,
            "message": "Document uploaded successfully",
            "document": document_metadata,
            "block": block
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/documents', methods=['GET'])
@login_required
def get_documents():
    """Get all documents or documents for a specific DID"""
    try:
        did_id = request.args.get('did_id')
        
        if did_id:
            documents = document_manager.get_documents_by_did(did_id)
        else:
            documents = document_manager.get_all_documents()
        
        return jsonify({
            "success": True,
            "documents": documents,
            "total": len(documents)
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/document/<doc_id>', methods=['GET'])
@login_required
def get_document(doc_id):
    """Get specific document metadata"""
    try:
        document = document_manager.get_document(doc_id)
        
        if not document:
            return jsonify({"error": "Document not found"}), 404
        
        return jsonify({
            "success": True,
            "document": document
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/document/<doc_id>/verify', methods=['POST'])
@login_required
def verify_document(doc_id):
    """Verify document integrity"""
    try:
        if 'file' not in request.files:
            return jsonify({"error": "No file provided"}), 400
        
        file = request.files['file']
        file_content = file.read()
        
        verification_result = document_manager.verify_document_integrity(doc_id, file_content)
        
        return jsonify({
            "success": True,
            "verification": verification_result
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ===========================
# Helper Functions
# ===========================

def generate_qr_code_with_url(did_id):
    """Generate QR code with proper verification URL"""
    verification_url = f"http://localhost:5000/did/{did_id}"
    
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(verification_url)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="#667eea", back_color="white")
    
    # Convert to base64
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    buffer.seek(0)
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return f"data:image/png;base64,{img_str}"

def generate_qr_code(data):
    """Generate QR code as base64 encoded image (legacy function)"""
    return generate_qr_code_with_url(data)


def get_config_risk_status():
    """Collect runtime configuration posture for risk scoring."""
    pinata_status = document_manager.get_pinata_config_status()
    key_status = did_manager.get_key_protection_status()
    return {
        "using_default_session_secret": app.secret_key == DEFAULT_SESSION_SECRET,
        "missing_pinata_config": pinata_status["missing_config"],
        "key_encryption_configured": key_status["encryption_configured"],
        "pinata_status": pinata_status,
        "key_status": key_status
    }


def get_simulation_state():
    """Derive tamper simulation state from recent events."""
    recent = risk_manager.get_recent_events(limit=20)
    tamper_events = [e for e in recent if e.get("event_type") == "tamper_simulation"]
    if not tamper_events:
        return {
            "last_tamper_detected": False,
            "last_simulation": None
        }

    latest = tamper_events[0]
    return {
        "last_tamper_detected": bool(latest.get("details", {}).get("detected")),
        "last_simulation": latest
    }


def _is_event_recent(event, minutes=10):
    """Return True if event timestamp is within a recent time window."""
    timestamp = event.get("timestamp")
    if not timestamp:
        return False

    try:
        event_dt = datetime.fromisoformat(timestamp)
        return event_dt >= datetime.now() - timedelta(minutes=minutes)
    except ValueError:
        return False


def get_auth_risk_state(email=None):
    """Track repeated failed logins as a standard security risk case."""
    recent = risk_manager.get_recent_events(limit=200)
    failures = []
    lockouts = []

    for event in recent:
        event_type = event.get("event_type")
        if event_type not in {"auth_failure", "auth_lockout"}:
            continue

        details = event.get("details", {})
        if email and details.get("email") != email:
            continue

        if event_type == "auth_failure" and _is_event_recent(event, minutes=15):
            failures.append(event)
        if event_type == "auth_lockout" and _is_event_recent(event, minutes=15):
            lockouts.append(event)

    failed_attempts = len(failures)
    lockout_active = len(lockouts) > 0 or failed_attempts >= 5

    return {
        "failed_attempts": failed_attempts,
        "lockout_active": lockout_active,
        "window_minutes": 15,
        "threshold": 5
    }


def build_security_alerts(overview, simulation_state, auth_state, chain_valid):
    """Create actionable alert cards for the dashboard security feed."""
    alerts = []

    open_risks = [r for r in overview.get("risks", []) if r.get("status") == "open"]
    for risk in open_risks:
        actions = [
            "Open the risk register and apply listed mitigation.",
            "Re-run tamper simulation after remediation.",
            "Document actions in your incident response log."
        ]

        if risk.get("id") == "R-001":
            actions = [
                "Set SESSION_SECRET to a long random value.",
                "Restart the app to activate the new session secret.",
                "Force logout all active sessions after rotation."
            ]
        elif risk.get("id") == "R-003":
            actions = [
                "Set KEY_ENCRYPTION_SECRET and keep it separate from SESSION_SECRET.",
                "Re-encrypt any legacy plaintext keys.",
                "Rotate DID keys if compromise is suspected."
            ]
        elif risk.get("id") == "R-006":
            actions = [
                "Temporarily block login for the targeted account.",
                "Reset password and review suspicious source IP addresses.",
                "Enable stronger password and monitoring controls."
            ]

        alerts.append({
            "severity": risk.get("severity", "medium"),
            "title": risk.get("title", "Active security risk"),
            "message": risk.get("mitigation", "Mitigation needed."),
            "actions": actions
        })

    if simulation_state.get("last_tamper_detected"):
        latest = simulation_state.get("last_simulation") or {}
        target = latest.get("details", {}).get("target", "record")
        alerts.append({
            "severity": "medium",
            "title": "Tamper attempt detected",
            "message": f"Recent {target} tamper simulation was detected successfully.",
            "actions": [
                "Re-issue affected credentials/documents from trusted source.",
                "Rotate DID key pair for high-value identities.",
                "Notify owner and security team with incident evidence."
            ]
        })

    if not chain_valid:
        alerts.append({
            "severity": "critical",
            "title": "Blockchain integrity alert",
            "message": "Ledger hash chain mismatch detected; writes should be paused immediately.",
            "actions": [
                "Pause new credential/document operations.",
                "Restore ledger from trusted backup and compare hashes.",
                "Rotate keys and re-issue high-impact records."
            ]
        })

    if auth_state.get("lockout_active"):
        alerts.append({
            "severity": "high",
            "title": "Possible account breach attempt",
            "message": f"{auth_state.get('failed_attempts', 0)} failed logins in {auth_state.get('window_minutes', 15)} minutes.",
            "actions": [
                "Confirm account owner identity.",
                "Reset password and review session/device activity.",
                "Keep account lockout until activity normalizes."
            ]
        })

    return alerts[:6]


@app.route('/api/risk-overview', methods=['GET'])
@login_required
def get_risk_overview():
    """Return risk register, security score, and mitigation posture."""
    try:
        chain_valid = blockchain.is_chain_valid()
        config_status = get_config_risk_status()
        key_status = config_status["key_status"]
        simulation_state = get_simulation_state()
        auth_state = get_auth_risk_state()

        overview = risk_manager.build_risk_overview(
            chain_valid=chain_valid,
            config_status=config_status,
            key_status=key_status,
            simulation_state=simulation_state,
            auth_state=auth_state
        )

        alerts = build_security_alerts(
            overview=overview,
            simulation_state=simulation_state,
            auth_state=auth_state,
            chain_valid=chain_valid
        )

        return jsonify({
            "success": True,
            "overview": overview,
            "config": config_status,
            "simulation": simulation_state,
            "auth": auth_state,
            "alerts": alerts
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/risk-events', methods=['GET'])
@login_required
def get_risk_events():
    """Return recent risk/tamper activity timeline."""
    try:
        limit = int(request.args.get('limit', 12))
        limit = max(1, min(limit, 50))
        events = risk_manager.get_recent_events(limit=limit)
        return jsonify({
            "success": True,
            "events": events
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/simulate-tamper', methods=['POST'])
@login_required
def simulate_tamper():
    """Simulate tamper attack and show detection/mitigation outcome."""
    try:
        payload = request.get_json(silent=True) or {}
        target = payload.get('target', 'credential')

        if target == 'credential':
            credentials = did_manager.get_all_credentials()
            if not credentials:
                return jsonify({"error": "No credentials available for tamper simulation"}), 400

            source_credential = dict(credentials[-1])
            tampered_credential = dict(source_credential)
            attrs = tampered_credential.get('attributes', {})
            if isinstance(attrs, dict):
                tampered_attrs = dict(attrs)
                tampered_attrs['tampered_demo_flag'] = 'modified-after-signing'
                tampered_credential['attributes'] = tampered_attrs
            else:
                tampered_credential['attributes'] = {"tampered_demo_flag": "modified-after-signing"}

            verification = did_manager.verify_credential(tampered_credential)
            detected = not verification.get('valid', False)
            mitigation_steps = [
                "Block acceptance of tampered credential.",
                "Trigger re-issuance workflow from trusted issuer.",
                "Store incident on blockchain for audit trail."
            ]

            block = blockchain.add_block({
                "type": "tamper_simulation",
                "target": "credential",
                "target_id": source_credential.get('id'),
                "detected": detected,
                "reason": verification.get('reason'),
                "user_email": session.get('user_email')
            })

            event = risk_manager.record_event(
                event_type="tamper_simulation",
                severity="medium" if detected else "high",
                summary="Credential tamper simulation executed",
                details={
                    "target": "credential",
                    "target_id": source_credential.get('id'),
                    "detected": detected,
                    "reason": verification.get('reason')
                }
            )

            return jsonify({
                "success": True,
                "simulation": {
                    "target": "credential",
                    "target_id": source_credential.get('id'),
                    "detected": detected,
                    "reason": verification.get('reason'),
                    "mitigation_steps": mitigation_steps,
                    "event": event,
                    "block": block
                }
            })

        if target == 'document':
            documents = document_manager.get_all_documents()
            if not documents:
                return jsonify({"error": "No documents available for tamper simulation"}), 400

            doc_id = next(iter(documents.keys()))
            document = document_manager.get_document(doc_id)
            if not document:
                return jsonify({"error": "Document metadata not found"}), 404

            local_path = document.get('local_path')
            if not local_path or not os.path.exists(local_path):
                return jsonify({"error": "Document file missing locally; cannot simulate tamper"}), 400

            with open(local_path, 'rb') as f:
                original_content = f.read()

            tampered_content = original_content + b"-tampered-demo"
            verification = document_manager.verify_document_integrity(doc_id, tampered_content)
            detected = not verification.get('valid', False)
            mitigation_steps = [
                "Reject tampered file due to hash mismatch.",
                "Request fresh upload from DID owner.",
                "Review upload logs and alert security team."
            ]

            block = blockchain.add_block({
                "type": "tamper_simulation",
                "target": "document",
                "target_id": doc_id,
                "detected": detected,
                "reason": verification.get('reason'),
                "user_email": session.get('user_email')
            })

            event = risk_manager.record_event(
                event_type="tamper_simulation",
                severity="medium" if detected else "high",
                summary="Document tamper simulation executed",
                details={
                    "target": "document",
                    "target_id": doc_id,
                    "detected": detected,
                    "reason": verification.get('reason')
                }
            )

            return jsonify({
                "success": True,
                "simulation": {
                    "target": "document",
                    "target_id": doc_id,
                    "detected": detected,
                    "reason": verification.get('reason'),
                    "mitigation_steps": mitigation_steps,
                    "event": event,
                    "block": block
                }
            })

        return jsonify({"error": "Invalid target. Use 'credential' or 'document'"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)