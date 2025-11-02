document.addEventListener('DOMContentLoaded', function() {
    const tabBtns = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');
    
    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const tabName = btn.getAttribute('data-tab');
            
            tabBtns.forEach(b => b.classList.remove('active'));
            tabContents.forEach(c => c.classList.remove('active'));
            
            btn.classList.add('active');
            document.getElementById(tabName).classList.add('active');
            
            if (tabName === 'dashboard') {
                loadDashboard();
            } else if (tabName === 'issue') {
                loadDIDOptions();
            }
        });
    });
    
    document.getElementById('create-did-form').addEventListener('submit', handleCreateDID);
    document.getElementById('issue-credential-form').addEventListener('submit', handleIssueCredential);
    document.getElementById('verify-credential-form').addEventListener('submit', handleVerifyCredential);
    document.getElementById('refresh-dashboard').addEventListener('click', loadDashboard);
});

async function handleCreateDID(e) {
    e.preventDefault();
    
    const name = document.getElementById('name').value;
    const resultDiv = document.getElementById('create-result');
    
    try {
        const response = await fetch('/api/create-did', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ name })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            resultDiv.className = 'result success show';
            resultDiv.innerHTML = `
                <h3>DID Created Successfully!</h3>
                <p><strong>DID:</strong> ${data.did}</p>
                <p><strong>Name:</strong> ${data.name}</p>
                <p><strong>Block Index:</strong> ${data.block.index}</p>
                <details>
                    <summary>View Public Key</summary>
                    <pre>${data.public_key}</pre>
                </details>
                <details>
                    <summary>View Block Data</summary>
                    <pre>${JSON.stringify(data.block, null, 2)}</pre>
                </details>
            `;
            document.getElementById('create-did-form').reset();
        } else {
            throw new Error(data.error || 'Failed to create DID');
        }
    } catch (error) {
        resultDiv.className = 'result error show';
        resultDiv.innerHTML = `<h3>Error</h3><p>${error.message}</p>`;
    }
}

async function loadDIDOptions() {
    try {
        const response = await fetch('/api/get-dids');
        const data = await response.json();
        
        const issuerSelect = document.getElementById('issuer-did');
        const subjectSelect = document.getElementById('subject-did');
        
        issuerSelect.innerHTML = '<option value="">Select Issuer DID</option>';
        subjectSelect.innerHTML = '<option value="">Select Subject DID</option>';
        
        Object.entries(data.dids).forEach(([did, info]) => {
            const option1 = document.createElement('option');
            option1.value = did;
            option1.textContent = `${info.name} (${did.substring(0, 30)}...)`;
            issuerSelect.appendChild(option1);
            
            const option2 = document.createElement('option');
            option2.value = did;
            option2.textContent = `${info.name} (${did.substring(0, 30)}...)`;
            subjectSelect.appendChild(option2);
        });
    } catch (error) {
        console.error('Error loading DIDs:', error);
    }
}

async function handleIssueCredential(e) {
    e.preventDefault();
    
    const issuerDid = document.getElementById('issuer-did').value;
    const subjectDid = document.getElementById('subject-did').value;
    const credentialType = document.getElementById('credential-type').value;
    const attributesText = document.getElementById('attributes').value;
    const resultDiv = document.getElementById('issue-result');
    
    try {
        let attributes = {};
        if (attributesText.trim()) {
            attributes = JSON.parse(attributesText);
        }
        
        const response = await fetch('/api/issue-credential', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                issuer_did: issuerDid,
                subject_did: subjectDid,
                credential_type: credentialType,
                attributes: attributes
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            resultDiv.className = 'result success show';
            resultDiv.innerHTML = `
                <h3>Credential Issued Successfully!</h3>
                <p><strong>Credential ID:</strong> ${data.credential.id}</p>
                <p><strong>Type:</strong> ${data.credential.type}</p>
                <p><strong>Issuer:</strong> ${data.credential.issuer}</p>
                <p><strong>Subject:</strong> ${data.credential.subject}</p>
                <p><strong>Block Index:</strong> ${data.block.index}</p>
                <details>
                    <summary>View Full Credential (Copy for Verification)</summary>
                    <pre id="credential-data">${JSON.stringify(data.credential, null, 2)}</pre>
                    <button onclick="copyCredential()" class="btn btn-secondary" style="margin-top: 10px;">Copy to Clipboard</button>
                </details>
            `;
            document.getElementById('issue-credential-form').reset();
        } else {
            throw new Error(data.error || 'Failed to issue credential');
        }
    } catch (error) {
        resultDiv.className = 'result error show';
        resultDiv.innerHTML = `<h3>Error</h3><p>${error.message}</p>`;
    }
}

function copyCredential() {
    const credentialData = document.getElementById('credential-data').textContent;
    navigator.clipboard.writeText(credentialData).then(() => {
        alert('Credential copied to clipboard!');
    });
}

async function handleVerifyCredential(e) {
    e.preventDefault();
    
    const credentialJson = document.getElementById('credential-json').value;
    const resultDiv = document.getElementById('verify-result');
    
    try {
        const credential = JSON.parse(credentialJson);
        
        const response = await fetch('/api/verify-credential', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ credential })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            const isValid = data.verification.valid && data.chain_valid;
            resultDiv.className = `result ${isValid ? 'success' : 'error'} show`;
            resultDiv.innerHTML = `
                <h3>Verification Result</h3>
                <p><strong>Signature Valid:</strong> ${data.verification.valid ? 'Yes ✓' : 'No ✗'}</p>
                <p><strong>Blockchain Valid:</strong> ${data.chain_valid ? 'Yes ✓' : 'No ✗'}</p>
                <p><strong>Reason:</strong> ${data.verification.reason}</p>
                <p><strong>Verification Block:</strong> ${data.block.index}</p>
                <details>
                    <summary>View Block Data</summary>
                    <pre>${JSON.stringify(data.block, null, 2)}</pre>
                </details>
            `;
        } else {
            throw new Error(data.error || 'Failed to verify credential');
        }
    } catch (error) {
        resultDiv.className = 'result error show';
        resultDiv.innerHTML = `<h3>Error</h3><p>${error.message}</p>`;
    }
}

async function loadDashboard() {
    try {
        const response = await fetch('/api/dashboard');
        const data = await response.json();
        
        displayDIDs(data.dids);
        displayCredentials(data.credentials);
        displayBlockchain(data.blockchain, data.chain_valid);
        
    } catch (error) {
        console.error('Error loading dashboard:', error);
    }
}

function displayDIDs(dids) {
    const container = document.getElementById('dids-list');
    
    if (Object.keys(dids).length === 0) {
        container.innerHTML = '<div class="empty-state">No DIDs registered yet</div>';
        return;
    }
    
    container.innerHTML = '';
    Object.entries(dids).forEach(([did, info]) => {
        const didItem = document.createElement('div');
        didItem.className = 'did-item';
        didItem.innerHTML = `
            <h4>${info.name}</h4>
            <p><strong>DID:</strong> ${did}</p>
            <p><strong>Created:</strong> ${new Date(info.created_at).toLocaleString()}</p>
            <p><strong>Credentials:</strong> ${info.credentials_count}</p>
        `;
        container.appendChild(didItem);
    });
}

function displayCredentials(credentials) {
    const container = document.getElementById('credentials-list');
    
    if (credentials.length === 0) {
        container.innerHTML = '<div class="empty-state">No credentials issued yet</div>';
        return;
    }
    
    container.innerHTML = '';
    credentials.forEach(credential => {
        const credItem = document.createElement('div');
        credItem.className = 'credential-item';
        credItem.innerHTML = `
            <h4>${credential.type}</h4>
            <p><strong>ID:</strong> ${credential.id}</p>
            <p><strong>Issuer:</strong> ${credential.issuer}</p>
            <p><strong>Subject:</strong> ${credential.subject}</p>
            <p><strong>Issued:</strong> ${new Date(credential.issued_at).toLocaleString()}</p>
            <details>
                <summary>View Attributes</summary>
                <pre>${JSON.stringify(credential.attributes, null, 2)}</pre>
            </details>
        `;
        container.appendChild(credItem);
    });
}

function displayBlockchain(blockchain, chainValid) {
    const container = document.getElementById('blockchain-list');
    const statusSpan = document.getElementById('chain-status');
    
    statusSpan.className = `status ${chainValid ? 'valid' : 'invalid'}`;
    statusSpan.textContent = chainValid ? 'Chain Valid ✓' : 'Chain Invalid ✗';
    
    if (blockchain.length === 0) {
        container.innerHTML = '<div class="empty-state">No blocks in chain</div>';
        return;
    }
    
    container.innerHTML = '';
    blockchain.slice().reverse().forEach((block, index) => {
        const blockDiv = document.createElement('div');
        const isGenesis = block.data.type === 'genesis';
        blockDiv.className = `block ${isGenesis ? 'genesis' : ''}`;
        
        blockDiv.innerHTML = `
            <div class="block-header">
                <span class="block-index">Block #${block.index}</span>
                <span class="block-type">${block.data.type}</span>
            </div>
            <div class="block-hash">
                <strong>Hash:</strong> ${block.hash}
            </div>
            <div class="block-hash">
                <strong>Previous Hash:</strong> ${block.previous_hash}
            </div>
            <div class="block-hash">
                <strong>Timestamp:</strong> ${new Date(block.timestamp).toLocaleString()}
            </div>
            <div class="block-data">
                <strong>Data:</strong>
                <pre>${JSON.stringify(block.data, null, 2)}</pre>
            </div>
        `;
        container.appendChild(blockDiv);
    });
}
