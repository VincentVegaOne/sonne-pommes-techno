#!/usr/bin/env python3
"""
BundesMessenger Federation Demo API
====================================
A demo backend for German government Matrix federation setup.
Optimized for Replit deployment - zero config, maximum functionality.

Author: Your friendly neighborhood paranoid engineer
License: MIT (because we love open source)
"""

import os
import jwt
import json
import hashlib
import secrets
import logging
from datetime import datetime, timedelta
from functools import wraps
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
import time

from flask import Flask, jsonify, request, render_template_string, Response
from flask_cors import CORS
from werkzeug.security import safe_str_cmp

# ==================== Configuration ====================
# Replit auto-sets these, but we provide defaults for local dev

class Config:
    """Configuration with sensible defaults and paranoid security"""
    JWT_SECRET = os.environ.get('JWT_SECRET', secrets.token_urlsafe(32))
    JWT_ALGORITHM = 'HS256'
    JWT_EXPIRY_MINUTES = 30
    API_VERSION = '1.0.0'
    MAX_REQUESTS_PER_MINUTE = 60
    ENABLE_RATE_LIMITING = True
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO')
    
    # Replit gives us HTTPS for free, nice!
    FORCE_HTTPS = os.environ.get('REPL_SLUG') is not None
    
    # For the paranoid: IP allowlisting (empty = allow all)
    ALLOWED_IP_RANGES = os.environ.get('ALLOWED_IPS', '').split(',') if os.environ.get('ALLOWED_IPS') else []

# ==================== Data Models ====================

@dataclass
class FederationServer:
    """A single federation server in our mesh"""
    name: str
    domain: str
    ip: str
    port: int = 8448
    region: str = "DE"
    status: str = "active"
    last_seen: Optional[str] = None
    
    def to_dict(self) -> Dict:
        return asdict(self)

# ==================== Mock Data ====================
# In production, this would come from a database (PostgreSQL ftw)

DEMO_SERVERS = [
    FederationServer("BMI", "matrix.bmi.bund.de", "10.47.1.10", 8448, "DE-BE"),
    FederationServer("BSI", "matrix.bsi.bund.de", "10.47.2.10", 8448, "DE-BN"),
    FederationServer("BVA", "matrix.bva.bund.de", "10.47.3.10", 8448, "DE-K"),
    FederationServer("BfV", "matrix.bfv.bund.de", "10.47.4.10", 8448, "DE-K"),
    FederationServer("BKA", "matrix.bka.bund.de", "10.47.5.10", 8448, "DE-WI"),
    FederationServer("THW", "matrix.thw.bund.de", "10.47.6.10", 8448, "DE-BN"),
    FederationServer("BBK", "matrix.bbk.bund.de", "10.47.7.10", 8448, "DE-BN"),
    FederationServer("BPol", "matrix.bpol.bund.de", "10.47.8.10", 8448, "DE-P"),
    FederationServer("Zoll", "matrix.zoll.bund.de", "10.47.9.10", 8448, "DE-K"),
    FederationServer("BfDI", "matrix.bfdi.bund.de", "10.47.10.10", 8448, "DE-BN"),
    # Add more for realism - German bureaucracy loves their acronyms
    *[FederationServer(
        f"B{i:02d}", 
        f"matrix.b{i:02d}.bund.de", 
        f"10.47.{i}.10", 
        8448,
        "DE-BE" if i % 3 == 0 else "DE-BN"
    ) for i in range(11, 31)]
]

# ==================== Flask App ====================

app = Flask(__name__)
CORS(app, origins=['*'])  # For demo only! Use specific origins in prod

# Logging setup
logging.basicConfig(
    level=getattr(logging, Config.LOG_LEVEL),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ==================== Rate Limiting ====================
# Poor man's rate limiting without Redis (because Replit free tier)

rate_limit_storage = {}

def rate_limit(max_calls: int = 60, window: int = 60):
    """Decorator for rate limiting endpoints"""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not Config.ENABLE_RATE_LIMITING:
                return f(*args, **kwargs)
                
            identifier = request.remote_addr
            now = time.time()
            
            # Clean old entries
            rate_limit_storage[identifier] = [
                timestamp for timestamp in rate_limit_storage.get(identifier, [])
                if now - timestamp < window
            ]
            
            # Check rate limit
            if len(rate_limit_storage.get(identifier, [])) >= max_calls:
                logger.warning(f"Rate limit exceeded for {identifier}")
                return jsonify({
                    "error": "Rate limit exceeded",
                    "retry_after": window
                }), 429
            
            # Record this call
            rate_limit_storage.setdefault(identifier, []).append(now)
            
            return f(*args, **kwargs)
        return wrapped
    return decorator

# ==================== JWT Helpers ====================

def generate_token(behorde: str, ip_range: str, validity_minutes: int = 30) -> Tuple[str, Dict]:
    """Generate a JWT token with all the security bells and whistles"""
    jti = hashlib.sha256(f"{behorde}{datetime.utcnow().timestamp()}".encode()).hexdigest()[:16]
    
    payload = {
        "sub": behorde,
        "ip_range": ip_range,
        "exp": datetime.utcnow() + timedelta(minutes=validity_minutes),
        "iat": datetime.utcnow(),
        "nbf": datetime.utcnow(),  # Not valid before
        "jti": jti,  # JWT ID for tracking
        "iss": "bundesmessenger-demo",  # Issuer
        "purpose": "federation_setup",
        "version": Config.API_VERSION,
        "permissions": ["read:servers", "download:tools"]
    }
    
    token = jwt.encode(payload, Config.JWT_SECRET, algorithm=Config.JWT_ALGORITHM)
    return token, payload

def verify_token(token: str) -> Optional[Dict]:
    """Verify and decode a JWT token"""
    try:
        payload = jwt.decode(
            token, 
            Config.JWT_SECRET, 
            algorithms=[Config.JWT_ALGORITHM],
            options={"verify_exp": True, "verify_nbf": True}
        )
        return payload
    except jwt.ExpiredSignatureError:
        logger.warning("Token expired")
        return None
    except jwt.InvalidTokenError as e:
        logger.warning(f"Invalid token: {e}")
        return None

def require_auth(f):
    """Decorator to require valid JWT authentication"""
    @wraps(f)
    def wrapped(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        
        if not auth_header.startswith('Bearer '):
            return jsonify({"error": "Missing or invalid authorization header"}), 401
        
        token = auth_header.split(' ')[1]
        payload = verify_token(token)
        
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401
        
        # Add payload to request context
        request.jwt_payload = payload
        return f(*args, **kwargs)
    
    return wrapped

# ==================== HTML Templates ====================

LANDING_PAGE = """
<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BundesMessenger Federation Demo</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        
        :root {
            --primary: #0066cc;
            --secondary: #003366;
            --success: #10b981;
            --danger: #ef4444;
            --bg: #f8fafc;
            --card-bg: #ffffff;
            --text: #1e293b;
            --text-muted: #64748b;
            --border: #e2e8f0;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
            background: linear-gradient(135deg, var(--secondary) 0%, var(--primary) 100%);
            min-height: 100vh;
            color: var(--text);
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 2rem;
        }
        
        .header {
            text-align: center;
            color: white;
            margin-bottom: 3rem;
        }
        
        .header h1 {
            font-size: 2.5rem;
            margin-bottom: 0.5rem;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 1rem;
        }
        
        .header p {
            font-size: 1.25rem;
            opacity: 0.95;
        }
        
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        
        .card {
            background: var(--card-bg);
            border-radius: 12px;
            padding: 2rem;
            box-shadow: 0 10px 25px rgba(0,0,0,0.1);
        }
        
        .card h2 {
            margin-bottom: 1rem;
            color: var(--secondary);
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        
        .form-group {
            margin-bottom: 1.5rem;
        }
        
        label {
            display: block;
            margin-bottom: 0.5rem;
            font-weight: 600;
            color: var(--text);
        }
        
        input, select, textarea {
            width: 100%;
            padding: 0.75rem;
            border: 2px solid var(--border);
            border-radius: 6px;
            font-size: 1rem;
            transition: border-color 0.3s;
        }
        
        input:focus, select:focus, textarea:focus {
            outline: none;
            border-color: var(--primary);
        }
        
        button {
            background: var(--primary);
            color: white;
            border: none;
            padding: 0.75rem 2rem;
            border-radius: 6px;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s;
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
        }
        
        button:hover {
            background: var(--secondary);
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(0,102,204,0.3);
        }
        
        .token-display {
            background: #1a1a1a;
            color: #10b981;
            padding: 1.5rem;
            border-radius: 6px;
            font-family: 'Fira Code', 'Consolas', monospace;
            word-break: break-all;
            margin: 1.5rem 0;
            position: relative;
            font-size: 0.9rem;
        }
        
        .copy-btn {
            position: absolute;
            top: 1rem;
            right: 1rem;
            background: var(--success);
            padding: 0.5rem 1rem;
            font-size: 0.875rem;
        }
        
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        
        .stat-card {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            color: white;
            padding: 1.5rem;
            border-radius: 8px;
            text-align: center;
        }
        
        .stat-number {
            font-size: 2rem;
            font-weight: bold;
            margin-bottom: 0.25rem;
        }
        
        .stat-label {
            font-size: 0.875rem;
            opacity: 0.9;
        }
        
        code {
            background: var(--bg);
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            font-family: 'Fira Code', monospace;
            font-size: 0.875rem;
        }
        
        pre {
            background: var(--bg);
            padding: 1rem;
            border-radius: 6px;
            overflow-x: auto;
            border: 1px solid var(--border);
        }
        
        .endpoint-list {
            background: var(--bg);
            padding: 1.5rem;
            border-radius: 6px;
            margin-top: 1rem;
        }
        
        .endpoint-list ul {
            list-style: none;
        }
        
        .endpoint-list li {
            padding: 0.5rem 0;
            border-bottom: 1px solid var(--border);
        }
        
        .endpoint-list li:last-child {
            border-bottom: none;
        }
        
        .badge {
            display: inline-block;
            padding: 0.25rem 0.75rem;
            background: var(--success);
            color: white;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
            margin-left: 0.5rem;
        }
        
        .alert {
            padding: 1rem;
            border-radius: 6px;
            margin-bottom: 1rem;
        }
        
        .alert-info {
            background: #dbeafe;
            color: #1e40af;
            border: 1px solid #93c5fd;
        }
        
        details {
            margin-top: 1rem;
        }
        
        summary {
            cursor: pointer;
            font-weight: 600;
            padding: 0.5rem;
            background: var(--bg);
            border-radius: 4px;
        }
        
        summary:hover {
            background: var(--border);
        }
        
        .loading {
            display: none;
            text-align: center;
            padding: 2rem;
        }
        
        .spinner {
            border: 3px solid var(--border);
            border-top: 3px solid var(--primary);
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
            margin: 0 auto;
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>
                <span>🔐</span>
                <span>BundesMessenger Federation Demo</span>
            </h1>
            <p>Sichere Matrix-Federation für deutsche Behörden</p>
        </div>

        <div class="stats">
            <div class="stat-card">
                <div class="stat-number">{{ server_count }}</div>
                <div class="stat-label">Behörden</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">8448</div>
                <div class="stat-label">Federation Port</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">E2EE</div>
                <div class="stat-label">Verschlüsselung</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">🇩🇪</div>
                <div class="stat-label">DSGVO Konform</div>
            </div>
        </div>

        <div class="grid">
            <div class="card">
                <h2>🎫 JWT Token Generator</h2>
                <div class="alert alert-info">
                    ℹ️ In Production kommt das vom BSI mit mTLS und Hardware Security Module!
                </div>
                
                <div class="form-group">
                    <label>Behörde:</label>
                    <select id="behorde">
                        <option value="demo">Demo-Behörde</option>
                        <option value="bmi">Bundesministerium des Innern</option>
                        <option value="bsi">BSI - Bundesamt für Sicherheit in der IT</option>
                        <option value="bva">Bundesverwaltungsamt</option>
                        <option value="bka">Bundeskriminalamt</option>
                        <option value="thw">Technisches Hilfswerk</option>
                    </select>
                </div>
                
                <div class="form-group">
                    <label>IP-Range (CIDR):</label>
                    <input id="ip_range" type="text" value="10.0.0.0/8" placeholder="10.0.0.0/8">
                    <small style="color: var(--text-muted);">Format: 192.168.1.0/24</small>
                </div>
                
                <div class="form-group">
                    <label>Gültigkeit (Minuten):</label>
                    <input id="validity" type="number" value="30" min="5" max="1440">
                </div>
                
                <button onclick="generateToken()">
                    <span>🎲</span>
                    <span>Token Generieren</span>
                </button>
                
                <div id="token-output"></div>
            </div>

            <div class="card">
                <h2>📡 API Endpoints</h2>
                <div class="endpoint-list">
                    <ul>
                        <li>
                            <code>GET /api/v1/federation/servers</code>
                            <span class="badge">AUTH</span>
                        </li>
                        <li>
                            <code>POST /api/v1/auth/token</code>
                        </li>
                        <li>
                            <code>GET /api/v1/federation/servers.csv</code>
                        </li>
                        <li>
                            <code>GET /api/v1/federation/servers/{id}</code>
                            <span class="badge">AUTH</span>
                        </li>
                        <li>
                            <code>GET /health</code>
                        </li>
                        <li>
                            <code>GET /metrics</code>
                        </li>
                    </ul>
                </div>
            </div>
        </div>

        <div class="card">
            <h2>💻 Quick Start</h2>
            <pre><code># 1. Token generieren (oben)

# 2. Server-Liste abrufen
curl -H "Authorization: Bearer YOUR_TOKEN" \\
  {{ request.url_root }}api/v1/federation/servers | jq

# 3. Setup-Script downloaden
curl -O {{ request.url_root }}static/federation-setup.py

# 4. Script ausführen
python3 federation-setup.py \\
  --token YOUR_TOKEN \\
  --api-url {{ request.url_root }}api/v1

# 5. Firewall-Regeln anwenden und fertig! 🎉</code></pre>
        </div>

        <div class="card">
            <h2>🔍 Server Discovery Test</h2>
            <button onclick="testDiscovery()">Test Server Discovery</button>
            <div id="discovery-results"></div>
        </div>
    </div>

    <script>
        async function generateToken() {
            const data = {
                behorde: document.getElementById('behorde').value,
                ip_range: document.getElementById('ip_range').value,
                validity: parseInt(document.getElementById('validity').value)
            };
            
            try {
                const response = await fetch('/api/v1/auth/token', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify(data)
                });
                
                const result = await response.json();
                
                if (response.ok) {
                    document.getElementById('token-output').innerHTML = `
                        <h3 style="margin-top: 1.5rem;">✨ Dein Token:</h3>
                        <div class="token-display">
                            ${result.token}
                            <button class="copy-btn" onclick="copyToClipboard('${result.token}')">
                                📋 Copy
                            </button>
                        </div>
                        <details>
                            <summary>🔍 Token Details (für Nerds)</summary>
                            <pre style="margin-top: 1rem;">${JSON.stringify(result.payload, null, 2)}</pre>
                        </details>
                        <div class="alert alert-info" style="margin-top: 1rem;">
                            ✅ Token ist ${result.validity} Minuten gültig<br>
                            <small>Expires: ${new Date(result.payload.exp * 1000).toLocaleString('de-DE')}</small>
                        </div>
                    `;
                } else {
                    alert('Fehler: ' + result.error);
                }
            } catch (error) {
                alert('Fehler beim Generieren: ' + error);
            }
        }
        
        async function testDiscovery() {
            const token = prompt('Bitte JWT Token eingeben:');
            if (!token) return;
            
            document.getElementById('discovery-results').innerHTML = '<div class="loading"><div class="spinner"></div></div>';
            document.querySelector('.loading').style.display = 'block';
            
            try {
                const response = await fetch('/api/v1/federation/servers', {
                    headers: {'Authorization': 'Bearer ' + token}
                });
                
                const data = await response.json();
                
                if (response.ok) {
                    let html = '<h3 style="margin-top: 1rem;">Gefundene Server:</h3><ul>';
                    data.servers.forEach(server => {
                        html += `<li>${server.name} - ${server.domain} (${server.ip})</li>`;
                    });
                    html += '</ul>';
                    document.getElementById('discovery-results').innerHTML = html;
                } else {
                    document.getElementById('discovery-results').innerHTML = 
                        `<div class="alert alert-danger">Fehler: ${data.error}</div>`;
                }
            } catch (error) {
                document.getElementById('discovery-results').innerHTML = 
                    `<div class="alert alert-danger">Fehler: ${error}</div>`;
            }
        }
        
        function copyToClipboard(text) {
            navigator.clipboard.writeText(text).then(() => {
                alert('Token kopiert!');
            });
        }
    </script>
</body>
</html>
"""

# ==================== API Routes ====================

@app.route('/')
def index():
    """Landing page with JWT generator and documentation"""
    return render_template_string(
        LANDING_PAGE,
        server_count=len(DEMO_SERVERS),
        api_version=Config.API_VERSION
    )

@app.route('/health')
def health():
    """Health check endpoint for monitoring"""
    return jsonify({
        "status": "healthy",
        "version": Config.API_VERSION,
        "timestamp": datetime.utcnow().isoformat(),
        "servers_available": len(DEMO_SERVERS),
        "uptime": time.process_time()
    })

@app.route('/metrics')
def metrics():
    """Prometheus-style metrics endpoint"""
    metrics_text = f"""# HELP federation_servers_total Total number of federation servers
# TYPE federation_servers_total gauge
federation_servers_total {len(DEMO_SERVERS)}

# HELP api_version_info API version information
# TYPE api_version_info gauge
api_version_info{{version="{Config.API_VERSION}"}} 1

# HELP jwt_secret_configured JWT secret is configured
# TYPE jwt_secret_configured gauge
jwt_secret_configured {1 if Config.JWT_SECRET else 0}
"""
    return Response(metrics_text, mimetype='text/plain')

@app.route('/api/v1/auth/token', methods=['POST'])
@rate_limit(max_calls=10, window=60)  # Max 10 tokens per minute
def create_token():
    """Generate a JWT token for authentication"""
    data = request.json or {}
    
    # Validate input
    behorde = data.get('behorde', 'demo')
    ip_range = data.get('ip_range', '10.0.0.0/8')
    validity = min(int(data.get('validity', 30)), 1440)  # Max 24 hours
    
    try:
        token, payload = generate_token(behorde, ip_range, validity)
        
        logger.info(f"Token generated for {behorde} from {request.remote_addr}")
        
        return jsonify({
            "token": token,
            "payload": payload,
            "validity": validity,
            "type": "Bearer",
            "usage": "Include in Authorization header as: Bearer <token>"
        }), 200
        
    except Exception as e:
        logger.error(f"Token generation failed: {e}")
        return jsonify({"error": "Token generation failed"}), 500

@app.route('/api/v1/federation/servers', methods=['GET'])
@require_auth
@rate_limit(max_calls=30, window=60)
def get_servers():
    """Get the list of federation servers (requires authentication)"""
    # Get filters from query params
    status_filter = request.args.get('status', 'active')
    region_filter = request.args.get('region')
    
    servers = [s.to_dict() for s in DEMO_SERVERS]
    
    # Apply filters
    if status_filter:
        servers = [s for s in servers if s['status'] == status_filter]
    if region_filter:
        servers = [s for s in servers if s['region'] == region_filter]
    
    # Add metadata
    response = {
        "servers": servers,
        "total": len(servers),
        "version": Config.API_VERSION,
        "generated": datetime.utcnow().isoformat(),
        "requester": request.jwt_payload.get('sub'),
        "filters_applied": {
            "status": status_filter,
            "region": region_filter
        }
    }
    
    logger.info(f"Server list requested by {request.jwt_payload.get('sub')}")
    
    return jsonify(response)

@app.route('/api/v1/federation/servers/<server_id>', methods=['GET'])
@require_auth
def get_server_details(server_id):
    """Get details for a specific server"""
    server = next((s for s in DEMO_SERVERS if s.name.lower() == server_id.lower()), None)
    
    if not server:
        return jsonify({"error": "Server not found"}), 404
    
    return jsonify({
        "server": server.to_dict(),
        "health": {
            "status": "online",
            "latency_ms": 42,  # Mock latency
            "last_check": datetime.utcnow().isoformat()
        }
    })

@app.route('/api/v1/federation/servers.csv', methods=['GET'])
def get_servers_csv():
    """Export server list as CSV (no auth for demo purposes)"""
    csv_lines = ["name,domain,ip,port,region,status"]
    
    for server in DEMO_SERVERS:
        csv_lines.append(
            f"{server.name},{server.domain},{server.ip},{server.port},{server.region},{server.status}"
        )
    
    csv_content = "\n".join(csv_lines)
    
    return Response(
        csv_content,
        mimetype='text/csv',
        headers={
            'Content-Disposition': 'attachment; filename=federation-servers.csv',
            'X-Generated-At': datetime.utcnow().isoformat()
        }
    )

@app.route('/api/v1/federation/test', methods=['POST'])
@require_auth
def test_federation():
    """Test connectivity to federation servers"""
    servers_to_test = request.json.get('servers', [s.name for s in DEMO_SERVERS[:5]])
    
    results = []
    for server_name in servers_to_test:
        server = next((s for s in DEMO_SERVERS if s.name == server_name), None)
        if server:
            # Mock connectivity test
            results.append({
                "server": server_name,
                "reachable": True,
                "latency_ms": 20 + (hash(server_name) % 50),  # Fake but consistent latency
                "matrix_version": "1.95.0"
            })
    
    return jsonify({
        "results": results,
        "tested_at": datetime.utcnow().isoformat(),
        "test_initiated_by": request.jwt_payload.get('sub')
    })

# ==================== Error Handlers ====================

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found", "status": 404}), 404

@app.errorhandler(500)
def server_error(e):
    logger.error(f"Internal server error: {e}")
    return jsonify({"error": "Internal server error", "status": 500}), 500

@app.errorhandler(429)
def rate_limit_exceeded(e):
    return jsonify({
        "error": "Rate limit exceeded",
        "retry_after": "60 seconds",
        "status": 429
    }), 429

# ==================== Static Files ====================

@app.route('/static/federation-setup.py')
def download_setup_script():
    """Serve the federation setup script"""
    script_content = '''#!/usr/bin/env python3
"""
BundesMessenger Federation Setup Script
This would be the actual setup script that admins download and run.
For demo purposes, this is just a placeholder.
"""

import requests
import sys

def main():
    token = sys.argv[1] if len(sys.argv) > 1 else input("Enter JWT token: ")
    
    # Fetch server list
    response = requests.get(
        "https://bundesmessenger-demo.repl.co/api/v1/federation/servers",
        headers={"Authorization": f"Bearer {token}"}
    )
    
    if response.ok:
        servers = response.json()["servers"]
        print(f"Found {len(servers)} federation servers")
        # Generate firewall rules...
    else:
        print(f"Error: {response.text}")

if __name__ == "__main__":
    main()
'''
    return Response(
        script_content,
        mimetype='text/x-python',
        headers={'Content-Disposition': 'attachment; filename=federation-setup.py'}
    )

# ==================== Main Entry Point ====================

if __name__ == '__main__':
    # Print startup info
    print("=" * 60)
    print("🚀 BundesMessenger Federation Demo")
    print(f"📍 Version: {Config.API_VERSION}")
    print(f"🔐 JWT Secret: {'CONFIGURED' if Config.JWT_SECRET else 'NOT SET!'}")
    print(f"📊 Servers: {len(DEMO_SERVERS)}")
    print(f"🌐 Running on: http://0.0.0.0:5000")
    print("=" * 60)
    
    # Replit handles HTTPS, so we just run HTTP
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=os.environ.get('REPL_SLUG') is None  # Debug only in local dev
    )
