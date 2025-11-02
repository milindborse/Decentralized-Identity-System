from flask import Flask, render_template, request, jsonify
from blockchain import Blockchain
from did_manager import DIDManager
import os

app = Flask(__name__)
app.secret_key = os.environ.get('SESSION_SECRET', 'dev-secret-key-change-in-production')

blockchain = Blockchain()
did_manager = DIDManager()


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/create-did', methods=['POST'])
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
            "public_key": did_info["public_key"]
        }
        
        block = blockchain.add_block(block_data)
        
        return jsonify({
            "success": True,
            "did": did_info["did"],
            "name": name,
            "public_key": did_info["public_key"],
            "block": block
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/issue-credential', methods=['POST'])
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
            "attributes": attributes
        }
        
        block = blockchain.add_block(block_data)
        
        return jsonify({
            "success": True,
            "credential": credential,
            "block": block
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/verify-credential', methods=['POST'])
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
            "chain_valid": chain_valid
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
def get_dids():
    try:
        all_dids = did_manager.get_all_dids()
        return jsonify({"dids": all_dids})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
