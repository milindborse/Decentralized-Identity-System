// ===========================
// DIDChainSecure Frontend Logic
// ===========================

let lastAlertSignature = '';
let swReady = null;
let audioUnlocked = false;
let audioCtx = null;

document.addEventListener('DOMContentLoaded', function() {
    // Load initial stats
    loadStats();

    // Load risk center if on dashboard
    if (document.getElementById('risk-register-body')) {
        loadRiskCenter();
    }
    
    // Load documents if on dashboard
    if (document.getElementById('documents-table-body')) {
        loadDocuments();
    }
    
    // Auto-refresh stats every 30 seconds
    setInterval(loadStats, 30000);

    // Auto-refresh risk center every 45 seconds
    if (document.getElementById('risk-register-body')) {
        setInterval(loadRiskCenter, 45000);
    }
    
    // Initialize form handlers
    initializeForms();
    
    // Load DID options when modals open
    const issueModal = document.getElementById('issueCredentialModal');
    if (issueModal) {
        issueModal.addEventListener('show.bs.modal', loadDIDOptions);
    }
    
    // NEW: Load DID options for document upload modal
    const uploadModal = document.getElementById('uploadDocumentModal');
    if (uploadModal) {
        uploadModal.addEventListener('show.bs.modal', loadDIDOptionsForDocuments);
    }
    
    // NEW: File input preview
    const fileInput = document.getElementById('document-file');
    if (fileInput) {
        fileInput.addEventListener('change', handleFilePreview);
    }

    // Request permission for browser notifications (used for security alerts)
    try {
        if ("Notification" in window) {
            if (Notification.permission === 'default') {
                Notification.requestPermission().then((perm) => {
                    console.log('Notification permission:', perm);
                });
            }
        }
    } catch (e) {
        console.warn('Notification API not available:', e);
    }

    // Register Service Worker for actionable notifications (HTTPS or localhost required)
    try {
        if ('serviceWorker' in navigator) {
            navigator.serviceWorker.register('/sw.js', { scope: '/' })
                .then(() => {
                    swReady = navigator.serviceWorker.ready;
                    console.log('Service Worker registered');
                })
                .catch((e) => console.warn('Service Worker registration failed:', e));

            navigator.serviceWorker.addEventListener('message', (event) => {
                const msg = event.data || {};
                if (msg.type === 'refresh_risk_center') {
                    loadRiskCenter();
                    showToast('Risk Center refreshed from alert action', 'info');
                }
                if (msg.type === 'acknowledged_alert') {
                    showToast('Alert acknowledged', 'info');
                }
            });
        }
    } catch (e) {
        console.warn('Service Worker API not available:', e);
    }

    // Unlock audio on first user interaction (required by autoplay policies)
    const unlock = () => {
        if (audioUnlocked) return;
        try {
            audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
            if (audioCtx && audioCtx.resume) {
                audioCtx.resume();
            }
            audioUnlocked = true;
        } catch (e) {
            console.warn('Audio unlock failed:', e);
        }
        window.removeEventListener('pointerdown', unlock);
        window.removeEventListener('keydown', unlock);
    };
    window.addEventListener('pointerdown', unlock, { once: true });
    window.addEventListener('keydown', unlock, { once: true });
});

function playAlertSound(severity = 'medium') {
    if (!audioUnlocked) return;
    try {
        audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
        const oscillator = audioCtx.createOscillator();
        const gain = audioCtx.createGain();

        const freq = severity === 'critical' ? 880 : severity === 'high' ? 740 : 660;
        oscillator.type = 'sine';
        oscillator.frequency.setValueAtTime(freq, audioCtx.currentTime);

        gain.gain.setValueAtTime(0.0001, audioCtx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.18, audioCtx.currentTime + 0.01);
        gain.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + 0.22);

        oscillator.connect(gain);
        gain.connect(audioCtx.destination);
        oscillator.start();
        oscillator.stop(audioCtx.currentTime + 0.24);

        try {
            if (navigator.vibrate) navigator.vibrate([120, 60, 120]);
        } catch (e) {}
    } catch (e) {
        console.warn('Alert sound failed:', e);
    }
}

async function notifySecurityEvent({ title, message, severity = 'medium' }) {
    playAlertSound(severity);

    // Best: Service Worker notification (supports action buttons)
    try {
        if (swReady) {
            const registration = await swReady;
            await registration.showNotification(title, {
                body: message,
                tag: 'security-alert',
                renotify: true,
                actions: [
                    { action: 'view_risks', title: 'View Risks' },
                    { action: 'refresh_risks', title: 'Refresh' },
                    { action: 'acknowledge', title: 'Acknowledge' }
                ]
            });
            return;
        }
    } catch (e) {
        console.warn('SW notification failed:', e);
    }

    // Fallback: page Notification API (no action buttons)
    try {
        if ("Notification" in window && Notification.permission === 'granted') {
            new Notification(title, {
                body: message,
                tag: 'security-alert',
                renotify: true
            });
            return;
        }
    } catch (e) {
        console.warn('Native notification failed:', e);
    }

    // Final fallback: toast
    const toastType = (severity === 'critical' || severity === 'high') ? 'danger' : 'warning';
    showToast(`${title}: ${message}`, toastType);
}

// ===========================
// Load Live Statistics
// ===========================
async function loadStats() {
    try {
        const response = await fetch('/api/stats');
        const data = await response.json();
        
        if (data.success) {
            const stats = data.stats;
            
            // Update stat cards
            document.getElementById('stat-blocks').textContent = stats.total_blocks;
            document.getElementById('stat-dids').textContent = stats.total_dids;
            document.getElementById('stat-credentials').textContent = stats.total_credentials;
            
            // NEW: Update documents stat
            const docsStat = document.getElementById('stat-documents');
            if (docsStat) {
                docsStat.textContent = stats.total_documents || 0;
            }
            
            // Format last update time
            const lastUpdate = new Date(stats.last_update);
            const timeString = lastUpdate.toLocaleString('en-US', {
                hour: '2-digit',
                minute: '2-digit',
                month: 'short',
                day: 'numeric'
            });
            
            const statUpdate = document.getElementById('stat-update');
            if (statUpdate) {
                statUpdate.textContent = timeString;
            }
            
            // Update chain status badge
            const statusBadge = document.getElementById('chain-status-badge');
            if (statusBadge) {
                if (stats.chain_valid) {
                    statusBadge.className = 'badge bg-success';
                    statusBadge.innerHTML = '<i class="bi bi-check-circle-fill"></i> Chain Valid';
                } else {
                    statusBadge.className = 'badge bg-danger';
                    statusBadge.innerHTML = '<i class="bi bi-x-circle-fill"></i> Chain Invalid';
                }
            }
            
            // Add animation to updated stats
            animateStatCards();
        }
    } catch (error) {
        console.error('Error loading stats:', error);
    }
}

function animateStatCards() {
    const statCards = document.querySelectorAll('.stat-card');
    statCards.forEach((card, index) => {
        setTimeout(() => {
            card.style.animation = 'none';
            setTimeout(() => {
                card.style.animation = 'fadeInUp 0.6s ease-out';
            }, 10);
        }, index * 100);
    });
}

// ===========================
// Initialize Form Handlers
// ===========================
function initializeForms() {
    const createForm = document.getElementById('create-did-form');
    if (createForm) {
        createForm.addEventListener('submit', handleCreateDID);
    }
    
    const issueForm = document.getElementById('issue-credential-form');
    if (issueForm) {
        issueForm.addEventListener('submit', handleIssueCredential);
    }
    
    const verifyForm = document.getElementById('verify-credential-form');
    if (verifyForm) {
        verifyForm.addEventListener('submit', handleVerifyCredential);
    }
    
    // NEW: Document upload form handler
    const uploadForm = document.getElementById('upload-document-form');
    if (uploadForm) {
        uploadForm.addEventListener('submit', handleUploadDocument);
    }
}

// ===========================
// Create DID Handler
// ===========================
async function handleCreateDID(e) {
    e.preventDefault();
    
    const name = document.getElementById('name').value;
    const resultDiv = document.getElementById('create-result');
    const submitBtn = e.target.querySelector('button[type="submit"]');
    
    // Show loading state
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Creating...';
    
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
            resultDiv.className = 'alert alert-success show';
            resultDiv.innerHTML = `
                <h5 class="alert-heading"><i class="bi bi-check-circle"></i> DID Created Successfully!</h5>
                <hr>
                <p><strong>DID:</strong> <code>${data.did}</code></p>
                <p><strong>Name:</strong> ${data.name}</p>
                <p><strong>Block Index:</strong> #${data.block.index}</p>
                ${data.ipfs_hash ? `<p><strong>IPFS Hash:</strong> <code>${data.ipfs_hash}</code></p>` : ''}
                <div class="mt-3">
                    <button class="btn btn-sm btn-outline-success" onclick="copyToClipboard('${data.did}')">
                        <i class="bi bi-clipboard"></i> Copy DID
                    </button>
                </div>
                ${data.qr_code ? `
                <div class="mt-3 text-center">
                    <p class="mb-2"><strong>QR Code:</strong></p>
                    <img src="${data.qr_code}" alt="QR Code" style="width: 150px; height: 150px; border-radius: 8px;">
                </div>
                ` : ''}
            `;
            
            // Reset form
            e.target.reset();
            
            // Reload stats
            loadStats();
            
            // Show success animation
            resultDiv.style.animation = 'fadeInUp 0.6s ease-out';
        } else {
            throw new Error(data.error || 'Failed to create DID');
        }
    } catch (error) {
        resultDiv.className = 'alert alert-danger show';
        resultDiv.innerHTML = `
            <h5 class="alert-heading"><i class="bi bi-x-circle"></i> Error</h5>
            <p>${error.message}</p>
        `;
    } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="bi bi-key"></i> Generate DID';
    }
}

// ===========================
// Load DID Options
// ===========================
async function loadDIDOptions() {
    try {
        const response = await fetch('/api/get-dids');
        const data = await response.json();
        
        const issuerSelect = document.getElementById('issuer-did');
        const subjectSelect = document.getElementById('subject-did');
        
        if (!issuerSelect || !subjectSelect) return;
        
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

// ===========================
// NEW: Load DID Options for Documents
// ===========================
async function loadDIDOptionsForDocuments() {
    try {
        const response = await fetch('/api/get-dids');
        const data = await response.json();
        
        const didSelect = document.getElementById('document-did');
        if (!didSelect) return;
        
        didSelect.innerHTML = '<option value="">Choose DID for this document</option>';
        
        Object.entries(data.dids).forEach(([did, info]) => {
            const option = document.createElement('option');
            option.value = did;
            option.textContent = `${info.name} (${did.substring(0, 30)}...)`;
            didSelect.appendChild(option);
        });
    } catch (error) {
        console.error('Error loading DIDs:', error);
    }
}

// ===========================
// NEW: File Preview Handler
// ===========================
function handleFilePreview(e) {
    const file = e.target.files[0];
    const preview = document.getElementById('file-preview');
    const fileInfo = document.getElementById('file-info');
    
    if (file) {
        const sizeInMB = (file.size / (1024 * 1024)).toFixed(2);
        fileInfo.innerHTML = `
            <div class="mt-2">
                <p class="mb-1"><strong>Name:</strong> ${file.name}</p>
                <p class="mb-1"><strong>Type:</strong> ${file.type || 'Unknown'}</p>
                <p class="mb-0"><strong>Size:</strong> ${sizeInMB} MB</p>
            </div>
        `;
        preview.style.display = 'block';
    } else {
        preview.style.display = 'none';
    }
}

// ===========================
// NEW: Upload Document Handler
// ===========================
async function handleUploadDocument(e) {
    e.preventDefault();
    
    const didId = document.getElementById('document-did').value;
    const documentType = document.getElementById('document-type').value;
    const fileInput = document.getElementById('document-file');
    const file = fileInput.files[0];
    
    const resultDiv = document.getElementById('upload-result');
    const submitBtn = e.target.querySelector('button[type="submit"]');
    
    // Validation
    if (!file) {
        resultDiv.className = 'alert alert-danger show';
        resultDiv.innerHTML = '<p class="mb-0">Please select a file to upload</p>';
        return;
    }
    
    // Check file size (10MB limit)
    if (file.size > 10 * 1024 * 1024) {
        resultDiv.className = 'alert alert-danger show';
        resultDiv.innerHTML = '<p class="mb-0">File size must be less than 10MB</p>';
        return;
    }
    
    // Show loading state
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Uploading...';
    
    try {
        // Create FormData
        const formData = new FormData();
        formData.append('file', file);
        formData.append('did_id', didId);
        formData.append('document_type', documentType);
        
        const response = await fetch('/api/upload-document', {
            method: 'POST',
            body: formData
        });
        
        const data = await response.json();
        
        if (response.ok) {
            resultDiv.className = 'alert alert-success show';
            resultDiv.innerHTML = `
                <h5 class="alert-heading"><i class="bi bi-check-circle"></i> Document Uploaded Successfully!</h5>
                <hr>
                <p><strong>Document ID:</strong> <code>${data.document.doc_id}</code></p>
                <p><strong>Document Type:</strong> ${data.document.document_type}</p>
                <p><strong>File Hash:</strong> <code>${data.document.file_hash.substring(0, 16)}...</code></p>
                ${data.document.ipfs_cid ? `
                    <p><strong>IPFS CID:</strong> <code>${data.document.ipfs_cid}</code></p>
                    <p class="mb-0">
                        <a href="https://ipfs.io/ipfs/${data.document.ipfs_cid}" target="_blank" class="btn btn-sm btn-outline-primary">
                            <i class="bi bi-box-arrow-up-right"></i> View on IPFS
                        </a>
                    </p>
                ` : '<p class="mb-0 text-warning"><i class="bi bi-exclamation-triangle"></i> IPFS upload not configured</p>'}
                <p class="mt-2"><strong>Block Index:</strong> #${data.block.index}</p>
            `;
            
            // Reset form
            e.target.reset();
            document.getElementById('file-preview').style.display = 'none';
            
            // Reload documents and stats
            loadDocuments();
            loadStats();
            
            resultDiv.style.animation = 'fadeInUp 0.6s ease-out';
        } else {
            throw new Error(data.error || 'Failed to upload document');
        }
    } catch (error) {
        resultDiv.className = 'alert alert-danger show';
        resultDiv.innerHTML = `
            <h5 class="alert-heading"><i class="bi bi-x-circle"></i> Upload Failed</h5>
            <p class="mb-0">${error.message}</p>
        `;
    } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="bi bi-cloud-upload"></i> Upload to IPFS';
    }
}

// ===========================
// NEW: Load Documents
// ===========================
async function loadDocuments() {
    const tableBody = document.getElementById('documents-table-body');
    const loading = document.getElementById('documents-loading');
    const container = document.getElementById('documents-container');
    const noDocuments = document.getElementById('no-documents');
    
    if (!tableBody) return;
    
    try {
        // Show loading
        if (loading) loading.style.display = 'block';
        if (container) container.style.display = 'none';
        
        const response = await fetch('/api/documents');
        const data = await response.json();
        
        if (data.success) {
            const documents = data.documents;
            
            // Hide loading
            if (loading) loading.style.display = 'none';
            if (container) container.style.display = 'block';
            
            if (Object.keys(documents).length === 0) {
                tableBody.innerHTML = '';
                if (noDocuments) noDocuments.style.display = 'block';
            } else {
                if (noDocuments) noDocuments.style.display = 'none';
                
                tableBody.innerHTML = Object.entries(documents)
                    .sort((a, b) => new Date(b[1].uploaded_at) - new Date(a[1].uploaded_at))
                    .map(([docId, doc]) => {
                        const uploadDate = new Date(doc.uploaded_at);
                        const formattedDate = uploadDate.toLocaleDateString('en-US', {
                            year: 'numeric',
                            month: 'short',
                            day: 'numeric',
                            hour: '2-digit',
                            minute: '2-digit'
                        });
                        
                        const sizeInKB = (doc.file_size / 1024).toFixed(2);
                        
                        return `
                            <tr>
                                <td>
                                    <span class="badge bg-primary">${doc.document_type}</span>
                                </td>
                                <td>
                                    <i class="bi bi-file-earmark"></i> ${doc.filename}
                                </td>
                                <td>
                                    <code class="small">${doc.did.substring(0, 25)}...</code>
                                </td>
                                <td>
                                    <code class="small" title="${doc.file_hash}">${doc.file_hash.substring(0, 12)}...</code>
                                </td>
                                <td>
                                    ${doc.ipfs_cid 
                                        ? `<a href="https://ipfs.io/ipfs/${doc.ipfs_cid}" target="_blank" class="btn btn-sm btn-outline-info" title="View on IPFS">
                                            <i class="bi bi-box-arrow-up-right"></i>
                                           </a>` 
                                        : '<span class="text-muted">-</span>'}
                                </td>
                                <td>${sizeInKB} KB</td>
                                <td class="small">${formattedDate}</td>
                                <td>
                                    <button class="btn btn-sm btn-outline-primary" onclick="viewDocumentDetails('${docId}')">
                                        <i class="bi bi-eye"></i>
                                    </button>
                                </td>
                            </tr>
                        `;
                    }).join('');
            }
        }
    } catch (error) {
        console.error('Error loading documents:', error);
        if (loading) loading.style.display = 'none';
        if (container) {
            container.style.display = 'block';
            tableBody.innerHTML = `
                <tr>
                    <td colspan="8" class="text-center text-danger">
                        <i class="bi bi-exclamation-triangle"></i> Error loading documents
                    </td>
                </tr>
            `;
        }
    }
}

// ===========================
// NEW: View Document Details
// ===========================
async function viewDocumentDetails(docId) {
    try {
        const response = await fetch(`/api/document/${docId}`);
        const data = await response.json();
        
        if (data.success) {
            const doc = data.document;
            const uploadDate = new Date(doc.uploaded_at).toLocaleString();
            
            showToast(`
                <strong>Document Details</strong><br>
                <small>ID: ${doc.doc_id}</small><br>
                <small>Type: ${doc.document_type}</small><br>
                <small>Hash: ${doc.file_hash.substring(0, 20)}...</small><br>
                <small>Uploaded: ${uploadDate}</small>
            `, 'info');
        }
    } catch (error) {
        console.error('Error viewing document:', error);
        showToast('Failed to load document details', 'danger');
    }
}

// ===========================
// Issue Credential Handler
// ===========================
async function handleIssueCredential(e) {
    e.preventDefault();
    
    const issuerDid = document.getElementById('issuer-did').value;
    const subjectDid = document.getElementById('subject-did').value;
    const credentialType = document.getElementById('credential-type').value;
    const attributesText = document.getElementById('attributes').value;
    const resultDiv = document.getElementById('issue-result');
    const submitBtn = e.target.querySelector('button[type="submit"]');
    
    // Show loading state
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Issuing...';
    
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
            resultDiv.className = 'alert alert-success show';
            resultDiv.innerHTML = `
                <h5 class="alert-heading"><i class="bi bi-award"></i> Credential Issued Successfully!</h5>
                <hr>
                <p><strong>Credential ID:</strong> <code>${data.credential.id}</code></p>
                <p><strong>Type:</strong> ${data.credential.type}</p>
                <p><strong>Issuer:</strong> <code>${data.credential.issuer.substring(0, 30)}...</code></p>
                <p><strong>Subject:</strong> <code>${data.credential.subject.substring(0, 30)}...</code></p>
                <p><strong>Block Index:</strong> #${data.block.index}</p>
                ${data.ipfs_hash ? `<p><strong>IPFS Hash:</strong> <code>${data.ipfs_hash}</code></p>` : ''}
                <div class="mt-3">
                    <button class="btn btn-sm btn-outline-success" onclick="copyCredential('${data.credential.id}')">
                        <i class="bi bi-clipboard"></i> Copy Credential
                    </button>
                </div>
                <details class="mt-3">
                    <summary class="btn btn-sm btn-outline-primary">View Full Credential</summary>
                    <pre class="mt-2 p-3 bg-dark text-light rounded" id="credential-data-${data.credential.id}">${JSON.stringify(data.credential, null, 2)}</pre>
                </details>
            `;
            
            // Reset form
            e.target.reset();
            
            // Reload stats
            loadStats();
            
            resultDiv.style.animation = 'fadeInUp 0.6s ease-out';
        } else {
            throw new Error(data.error || 'Failed to issue credential');
        }
    } catch (error) {
        resultDiv.className = 'alert alert-danger show';
        resultDiv.innerHTML = `
            <h5 class="alert-heading"><i class="bi bi-x-circle"></i> Error</h5>
            <p>${error.message}</p>
        `;
    } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="bi bi-award"></i> Issue Credential';
    }
}

// ===========================
// Verify Credential Handler
// ===========================
async function handleVerifyCredential(e) {
    e.preventDefault();
    
    const credentialJson = document.getElementById('credential-json').value;
    const resultDiv = document.getElementById('verify-result');
    const submitBtn = e.target.querySelector('button[type="submit"]');
    
    // Show loading state
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Verifying...';
    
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
            resultDiv.className = `alert ${isValid ? 'alert-success' : 'alert-danger'} show`;
            resultDiv.innerHTML = `
                <h5 class="alert-heading">
                    <i class="bi bi-${isValid ? 'check-circle' : 'x-circle'}"></i> 
                    Verification ${isValid ? 'Successful' : 'Failed'}
                </h5>
                <hr>
                <div class="row">
                    <div class="col-md-6">
                        <p><strong>Signature Valid:</strong> 
                            <span class="badge bg-${data.verification.valid ? 'success' : 'danger'}">
                                ${data.verification.valid ? '✓ Yes' : '✗ No'}
                            </span>
                        </p>
                    </div>
                    <div class="col-md-6">
                        <p><strong>Blockchain Valid:</strong> 
                            <span class="badge bg-${data.chain_valid ? 'success' : 'danger'}">
                                ${data.chain_valid ? '✓ Yes' : '✗ No'}
                            </span>
                        </p>
                    </div>
                </div>
                <p><strong>Reason:</strong> ${data.verification.reason}</p>
                <p><strong>Verification Block:</strong> #${data.block.index}</p>
            `;
            
            // Reload stats
            loadStats();
            
            resultDiv.style.animation = 'fadeInUp 0.6s ease-out';
        } else {
            throw new Error(data.error || 'Failed to verify credential');
        }
    } catch (error) {
        resultDiv.className = 'alert alert-danger show';
        resultDiv.innerHTML = `
            <h5 class="alert-heading"><i class="bi bi-x-circle"></i> Error</h5>
            <p>${error.message}</p>
        `;
    } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="bi bi-shield-check"></i> Verify Now';
    }
}

// ===========================
// Dashboard Functions (Legacy Support)
// ===========================
async function loadDashboard() {
    // Refresh stats and documents
    await loadStats();
    await loadDocuments();
    await loadRiskCenter();
    console.log('Dashboard refreshed');
}

// ===========================
// Risk Command Center
// ===========================
async function loadRiskCenter() {
    if (!document.getElementById('risk-register-body')) return;

    try {
        const [overviewResponse, eventsResponse] = await Promise.all([
            fetch('/api/risk-overview'),
            fetch('/api/risk-events?limit=10')
        ]);

        const overviewData = await overviewResponse.json();
        const eventsData = await eventsResponse.json();

        if (overviewData.success) {
            renderRiskOverview(overviewData.overview, overviewData.config);
            renderSecurityAlerts(overviewData.alerts || []);
        }

        if (eventsData.success) {
            renderRiskEvents(eventsData.events);
        }
    } catch (error) {
        console.error('Error loading risk center:', error);
    }
}

function renderSecurityAlerts(alerts) {
    const alertsEl = document.getElementById('security-alerts-list');
    const statusEl = document.getElementById('security-alerts-status');
    if (!alertsEl || !statusEl) return;

    if (!alerts.length) {
        statusEl.textContent = 'No active alerts';
        alertsEl.innerHTML = '<div class="text-success">No active security alerts. Controls look healthy.</div>';
        lastAlertSignature = '';
        return;
    }

    const highPriority = alerts.filter((a) => ['critical', 'high'].includes(a.severity)).length;
    statusEl.textContent = `${alerts.length} active`;

    alertsEl.innerHTML = alerts.map((alert) => {
        const actions = Array.isArray(alert.actions) ? alert.actions : [];
        return `
            <div class="security-alert-item security-alert-${alert.severity || 'medium'}">
                <div class="d-flex justify-content-between align-items-center mb-1 gap-2">
                    <strong>${alert.title || 'Security alert'}</strong>
                    <span class="risk-pill risk-pill-${alert.severity || 'medium'}">${alert.severity || 'medium'}</span>
                </div>
                <div class="small mb-2">${alert.message || 'Mitigation required.'}</div>
                <ol class="small mb-0 ps-3">
                    ${actions.map((item) => `<li>${item}</li>`).join('')}
                </ol>
            </div>
        `;
    }).join('');

    const nextSignature = JSON.stringify(alerts.map((a) => ({
        title: a.title,
        severity: a.severity,
        message: a.message
    })));

    if (nextSignature !== lastAlertSignature && highPriority > 0) {
        const topAlert = alerts.find(a => ['critical', 'high'].includes(a.severity)) || alerts[0];
        notifySecurityEvent({
            title: topAlert.title || 'Security Alert',
            message: topAlert.message || `${highPriority} high-priority alert(s) need action`,
            severity: topAlert.severity || 'high'
        });
    }
    lastAlertSignature = nextSignature;
}

function renderRiskOverview(overview, config) {
    const scoreEl = document.getElementById('risk-security-score');
    const captionEl = document.getElementById('risk-score-caption');
    const criticalEl = document.getElementById('risk-critical-count');
    const highEl = document.getElementById('risk-high-count');
    const mediumEl = document.getElementById('risk-medium-count');
    const lowEl = document.getElementById('risk-low-count');
    const tableBody = document.getElementById('risk-register-body');

    if (!scoreEl || !tableBody) return;

    scoreEl.textContent = overview.security_score;
    captionEl.textContent = overview.security_score >= 75
        ? 'Strong posture with active controls.'
        : 'Risk posture needs mitigation actions.';

    criticalEl.textContent = overview.severity_counts.critical;
    highEl.textContent = overview.severity_counts.high;
    mediumEl.textContent = overview.severity_counts.medium;
    lowEl.textContent = overview.severity_counts.low;

    tableBody.innerHTML = overview.risks.map((risk) => {
        return `
            <tr>
                <td><code>${risk.id}</code></td>
                <td>
                    <div class="fw-semibold">${risk.title}</div>
                    <small class="text-muted">${risk.mitigation}</small>
                </td>
                <td><span class="risk-pill risk-pill-${risk.severity}">${risk.severity}</span></td>
                <td><span class="risk-status">${risk.status}</span></td>
                <td><strong>${risk.score}</strong></td>
            </tr>
        `;
    }).join('');

    renderConfigGuard(config);
}

function renderConfigGuard(config) {
    const sessionEl = document.getElementById('guard-session-secret');
    const pinataEl = document.getElementById('guard-pinata-config');
    const keyEl = document.getElementById('guard-key-protection');
    const statusEl = document.getElementById('config-guard-status');

    if (!sessionEl || !pinataEl || !keyEl || !statusEl) return;

    const sessionOk = !config.using_default_session_secret;
    const pinataOk = !config.missing_pinata_config;
    const keyStatus = config.key_status || {};
    const keyOk = keyStatus.encryption_configured && (keyStatus.plaintext_keys || 0) === 0;

    sessionEl.textContent = sessionOk ? 'Protected' : 'Using Default';
    pinataEl.textContent = pinataOk ? 'Configured' : 'Missing Env';
    keyEl.textContent = keyOk
        ? `Encrypted (${keyStatus.encrypted_keys || 0}/${keyStatus.total_dids || 0})`
        : `Needs Attention (${keyStatus.plaintext_keys || 0} plaintext)`;

    const passCount = [sessionOk, pinataOk, keyOk].filter(Boolean).length;
    statusEl.textContent = `${passCount}/3 controls healthy`;
}

function renderRiskEvents(events) {
    const timeline = document.getElementById('risk-events-timeline');
    if (!timeline) return;

    if (!events.length) {
        timeline.innerHTML = '<div class="text-muted">No risk events recorded yet.</div>';
        return;
    }

    timeline.innerHTML = events.map((event) => {
        const timeText = new Date(event.timestamp).toLocaleString();
        return `
            <div class="risk-event-item">
                <div class="d-flex justify-content-between align-items-center gap-2">
                    <strong>${event.summary}</strong>
                    <span class="risk-pill risk-pill-${event.severity}">${event.severity}</span>
                </div>
                <div class="risk-event-meta mt-1">${event.event_type} · ${timeText}</div>
            </div>
        `;
    }).join('');
}

async function runTamperSimulation(target) {
    const resultEl = document.getElementById('tamper-simulation-result');
    if (!resultEl) return;

    resultEl.innerHTML = '<span class="text-muted">Running simulation...</span>';

    try {
        const response = await fetch('/api/simulate-tamper', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ target })
        });

        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.error || 'Simulation failed');
        }

        const sim = data.simulation;
        resultEl.innerHTML = `
            <div class="alert ${sim.detected ? 'alert-success' : 'alert-danger'} mb-0">
                <div class="fw-semibold mb-1">${sim.detected ? 'Tamper Detected' : 'Detection Missed'}</div>
                <div><strong>Target:</strong> ${sim.target} (${sim.target_id})</div>
                <div><strong>Reason:</strong> ${sim.reason}</div>
                <div class="mt-2"><strong>Mitigation:</strong></div>
                <ol class="mb-0">
                    ${sim.mitigation_steps.map((s) => `<li>${s}</li>`).join('')}
                </ol>
            </div>
        `;

        // Phone-style actionable notification for tamper simulation
        notifySecurityEvent({
            title: sim.detected ? 'Tamper Detected' : 'Detection Missed',
            message: `${sim.target} (${sim.target_id}) — ${sim.reason || 'No details'}`,
            severity: sim.detected ? 'high' : 'critical'
        });

        await loadRiskCenter();
        await loadStats();
        showToast(`Tamper simulation completed for ${target}`, sim.detected ? 'success' : 'danger');
    } catch (error) {
        console.error('Error running tamper simulation:', error);
        resultEl.innerHTML = `<div class="alert alert-danger mb-0">${error.message}</div>`;
    }
}

// ===========================
// Utility Functions
// ===========================
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast('Copied to clipboard!', 'success');
    }).catch(err => {
        console.error('Failed to copy:', err);
        showToast('Failed to copy', 'danger');
    });
}

function copyCredential(credentialId) {
    const credentialData = document.getElementById(`credential-data-${credentialId}`);
    if (credentialData) {
        copyToClipboard(credentialData.textContent);
    }
}

function showToast(message, type = 'info') {
    // Create toast element
    const toast = document.createElement('div');
    toast.className = `alert alert-${type} position-fixed top-0 end-0 m-3`;
    toast.style.zIndex = '9999';
    toast.style.animation = 'fadeInRight 0.3s ease-out';
    toast.innerHTML = `
        <i class="bi bi-${type === 'success' ? 'check-circle' : 'info-circle'}"></i> ${message}
    `;
    
    document.body.appendChild(toast);
    
    // Remove after 3 seconds
    setTimeout(() => {
        toast.style.animation = 'fadeOut 0.3s ease-out';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

// ===========================
// Smooth Scroll Animation
// ===========================
document.querySelectorAll('a[href^="#"]').forEach(anchor => {
    anchor.addEventListener('click', function (e) {
        e.preventDefault();
        const target = document.querySelector(this.getAttribute('href'));
        if (target) {
            target.scrollIntoView({
                behavior: 'smooth',
                block: 'start'
            });
        }
    });
});