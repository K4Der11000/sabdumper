#!/usr/bin/env python3
"""
Kader11000 Subdomain Enumerator - Web Interface
Advanced Subdomain Enumeration Tool with Professional Web Interface
"""

from flask import Flask, render_template, request, jsonify, send_file
import threading
import time
import os
import json
import dns.resolver
import requests
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import urllib3
import socket

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)
app.secret_key = 'kader11000-secret-key-2024'

# Global variable to store scan results
scan_results = {}
scan_lock = threading.Lock()

class SubdomainEnumerator:
    def __init__(self, domain, threads=50, timeout=3, output_file=None, 
                 custom_server=None, custom_dns=None):
        self.domain = domain
        self.threads = threads
        self.timeout = timeout
        self.output_file = output_file
        self.found_subdomains = set()
        self.lock = threading.Lock()
        self.scan_progress = 0
        self.status = "Initializing"
        
        # Auto-generate filename if not provided
        if not self.output_file:
            safe_domain = self.domain.replace('.', '_')
            self.output_file = f"results/subdomains_{safe_domain}.txt"
            os.makedirs('results', exist_ok=True)
        
        # Custom DNS setup
        self.custom_dns = custom_dns
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        
        if custom_dns:
            self.resolver.nameservers = [custom_dns]
        
        # Custom server setup
        self.custom_server = custom_server
        self.base_url = None
        
        if custom_server:
            if not custom_server.startswith(('http://', 'https://')):
                custom_server = 'http://' + custom_server
            
            try:
                parsed = urlparse(custom_server)
                if parsed.netloc:
                    self.base_url = f"{parsed.scheme}://{parsed.netloc}"
            except Exception:
                pass
        
        # API sources
        self.api_sources = [
            f"https://crt.sh/?q=%.{domain}&output=json",
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
        ]

    def update_progress(self, progress, status):
        """Update scan progress"""
        self.scan_progress = progress
        self.status = status

    def load_wordlist(self, wordlist_path="wordlists/default.txt"):
        """Load subdomain wordlist"""
        try:
            os.makedirs('wordlists', exist_ok=True)
            if not os.path.exists(wordlist_path):
                self.create_default_wordlist()
            
            with open(wordlist_path, 'r', encoding='utf-8') as file:
                return [line.strip() for line in file if line.strip() and not line.startswith('#')]
        except Exception:
            return self.create_default_wordlist()

    def create_default_wordlist(self):
        """Create default wordlist"""
        default_words = [
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'stage', 'prod',
            'api', 'blog', 'webmail', 'portal', 'support', 'shop', 'cdn',
            'static', 'img', 'images', 'download', 'forum', 'news', 'app',
            'mobile', 'm', 'secure', 'login', 'signin', 'account', 'cloud',
            'storage', 'db', 'database', 'backup', 'git', 'svn', 'vpn',
            'ssh', 'ns', 'ns1', 'ns2', 'dns', 'smtp', 'pop', 'imap', 'mx',
            'owa', 'exchange', 'remote', 'web', 'server', 'email', 'shop',
            'store', 'api', 'app', 'test', 'dev', 'staging', 'prod', 'beta'
        ]
        
        try:
            with open('wordlists/default.txt', 'w', encoding='utf-8') as f:
                for word in default_words:
                    f.write(f"{word}\n")
            return default_words
        except Exception:
            return default_words

    def check_subdomain_dns(self, subdomain):
        """Check subdomain via DNS"""
        try:
            answers = self.resolver.resolve(subdomain, 'A')
            if answers:
                ips = [str(answer) for answer in answers]
                return subdomain, ips
        except Exception:
            pass
        return None

    def check_subdomain_custom_server(self, subdomain):
        """Check subdomain on custom server"""
        if not self.base_url:
            return None
        
        try:
            url = f"{self.base_url}/"
            headers = {
                'Host': subdomain,
                'User-Agent': 'Mozilla/5.0 (Kader11000 Scanner)',
                'Accept': '*/*'
            }
            
            response = requests.get(
                url, 
                timeout=self.timeout,
                headers=headers,
                allow_redirects=False,
                verify=False
            )
            
            return subdomain, response.status_code, response.headers.get('Server', 'Unknown')
            
        except Exception:
            pass
        return None

    def check_subdomain_http(self, subdomain):
        """Check HTTP response"""
        schemes = ['https://', 'http://']
        for scheme in schemes:
            url = f"{scheme}{subdomain}"
            try:
                response = requests.get(
                    url, 
                    timeout=self.timeout,
                    headers={'User-Agent': 'Mozilla/5.0 (Kader11000 Scanner)'},
                    allow_redirects=True,
                    verify=False
                )
                if response.status_code < 500:
                    return url, response.status_code, response.headers.get('Server', 'Unknown')
            except Exception:
                continue
        return None

    def query_api_source(self, api_url):
        """Query public APIs"""
        try:
            headers = {'User-Agent': 'Mozilla/5.0 (Kader11000 Scanner)'}
            response = requests.get(api_url, timeout=self.timeout, headers=headers)
            if response.status_code == 200:
                return response.text
        except Exception:
            pass
        return None

    def parse_crtsh_data(self, data):
        """Parse crt.sh data"""
        subdomains = set()
        try:
            entries = json.loads(data)
            for entry in entries:
                name = entry.get('name_value', '')
                if name and self.domain in name:
                    names = name.split('\n')
                    for n in names:
                        n = n.strip().lower()
                        if n and self.domain in n:
                            subdomains.add(n)
        except Exception:
            pass
        return subdomains

    def parse_hackertarget_data(self, data):
        """Parse HackerTarget data"""
        subdomains = set()
        try:
            lines = data.split('\n')
            for line in lines:
                if ',' in line:
                    subdomain = line.split(',')[0].strip()
                    if subdomain and self.domain in subdomain:
                        subdomains.add(subdomain.lower())
        except Exception:
            pass
        return subdomains

    def brute_force_subdomains(self, wordlist):
        """Brute force subdomains"""
        total = len(wordlist)
        found_count = 0
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {}
            
            for i, word in enumerate(wordlist):
                subdomain = f"{word}.{self.domain}"
                futures[executor.submit(self.check_subdomain_dns, subdomain)] = (subdomain, i)
                
                # Update progress every 10 items
                if i % 10 == 0:
                    progress = min(50, (i / total) * 100)
                    self.update_progress(progress, f"DNS Enumeration: {i}/{total}")
            
            for future in as_completed(futures):
                subdomain, idx = futures[future]
                result = future.result()
                
                if result:
                    subdomain, ips = result
                    with self.lock:
                        if subdomain not in self.found_subdomains:
                            self.found_subdomains.add(subdomain)
                            found_count += 1
                            
                            http_result = self.check_subdomain_http(subdomain)
                            if http_result:
                                url, status, server = http_result

    def check_custom_server_subdomains(self, wordlist):
        """Check subdomains on custom server"""
        if not self.base_url:
            return
        
        total = len(wordlist)
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {}
            
            for i, word in enumerate(wordlist):
                subdomain = f"{word}.{self.domain}"
                futures[executor.submit(self.check_subdomain_custom_server, subdomain)] = (subdomain, i)
                
                if i % 10 == 0:
                    progress = 50 + min(25, (i / total) * 50)
                    self.update_progress(progress, f"Custom Server Check: {i}/{total}")
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    subdomain, status, info = result
                    with self.lock:
                        if subdomain not in self.found_subdomains:
                            self.found_subdomains.add(subdomain)

    def query_public_apis(self):
        """Query public APIs for subdomains"""
        self.update_progress(10, "Querying Public APIs...")
        
        for api_url in self.api_sources:
            data = self.query_api_source(api_url)
            if data:
                if 'crt.sh' in api_url:
                    subdomains = self.parse_crtsh_data(data)
                elif 'hackertarget' in api_url:
                    subdomains = self.parse_hackertarget_data(data)
                else:
                    continue
                
                for subdomain in subdomains:
                    if subdomain not in self.found_subdomains:
                        self.found_subdomains.add(subdomain)
        
        self.update_progress(25, "API Queries Complete")

    def save_results(self):
        """Save results to file"""
        try:
            os.makedirs(os.path.dirname(self.output_file) if os.path.dirname(self.output_file) else '.', exist_ok=True)
            
            with open(self.output_file, 'w', encoding='utf-8') as f:
                f.write(f"# Kader11000 Subdomain Enumeration Results\n")
                f.write(f"# Target: {self.domain}\n")
                f.write(f"# Date: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"# Subdomains Found: {len(self.found_subdomains)}\n")
                
                if self.custom_server:
                    f.write(f"# Custom Server: {self.custom_server}\n")
                if self.custom_dns:
                    f.write(f"# Custom DNS: {self.custom_dns}\n")
                
                f.write("#" + "="*60 + "\n\n")
                
                for subdomain in sorted(self.found_subdomains):
                    f.write(f"{subdomain}\n")
            
            return True
        except Exception:
            return False

    def run_enumeration(self, wordlist_path="wordlists/default.txt"):
        """Run complete enumeration process"""
        start_time = time.time()
        
        try:
            # Load wordlist
            wordlist = self.load_wordlist(wordlist_path)
            if not wordlist:
                self.update_progress(100, "Error: No wordlist available")
                return False
            
            # Step 1: Query public APIs
            self.query_public_apis()
            
            # Step 2: DNS brute force
            self.brute_force_subdomains(wordlist)
            
            # Step 3: Custom server check
            self.check_custom_server_subdomains(wordlist)
            
            # Save results
            self.update_progress(90, "Saving results...")
            self.save_results()
            
            # Complete
            elapsed_time = time.time() - start_time
            self.update_progress(100, f"Complete! Found {len(self.found_subdomains)} subdomains in {elapsed_time:.2f}s")
            
            return True
            
        except Exception as e:
            self.update_progress(100, f"Error: {str(e)}")
            return False

def scan_domain(scan_id, domain, threads, timeout, custom_server, custom_dns):
    """Run domain scan in background thread"""
    try:
        enumerator = SubdomainEnumerator(
            domain=domain,
            threads=threads,
            timeout=timeout,
            custom_server=custom_server,
            custom_dns=custom_dns
        )
        
        with scan_lock:
            scan_results[scan_id] = {
                'status': 'running',
                'progress': 0,
                'message': 'Initializing',
                'results': [],
                'start_time': time.time(),
                'enumerator': enumerator
            }
        
        # Run the scan
        success = enumerator.run_enumeration()
        
        with scan_lock:
            if success:
                scan_results[scan_id]['status'] = 'completed'
                scan_results[scan_id]['results'] = list(enumerator.found_subdomains)
                scan_results[scan_id]['file_path'] = enumerator.output_file
            else:
                scan_results[scan_id]['status'] = 'error'
            
            scan_results[scan_id]['end_time'] = time.time()
            scan_results[scan_id]['progress'] = 100
            
    except Exception as e:
        with scan_lock:
            scan_results[scan_id] = {
                'status': 'error',
                'progress': 100,
                'message': f'Scan failed: {str(e)}',
                'results': [],
                'end_time': time.time()
            }

@app.route('/')
def index():
    """Main page"""
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def start_scan():
    """Start new scan"""
    data = request.json
    domain = data.get('domain', '').strip()
    threads = int(data.get('threads', 50))
    timeout = float(data.get('timeout', 3))
    custom_server = data.get('custom_server', '').strip()
    custom_dns = data.get('custom_dns', '').strip()
    
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400
    
    # Generate unique scan ID
    scan_id = f"{domain}_{int(time.time())}"
    
    # Start scan in background thread
    thread = threading.Thread(
        target=scan_domain,
        args=(scan_id, domain, threads, timeout, custom_server, custom_dns)
    )
    thread.daemon = True
    thread.start()
    
    return jsonify({'scan_id': scan_id, 'message': 'Scan started successfully'})

@app.route('/api/scan/<scan_id>')
def get_scan_status(scan_id):
    """Get scan status"""
    with scan_lock:
        scan_data = scan_results.get(scan_id, {})
    
    if not scan_data:
        return jsonify({'error': 'Scan not found'}), 404
    
    enumerator = scan_data.get('enumerator')
    if enumerator:
        progress = enumerator.scan_progress
        message = enumerator.status
    else:
        progress = scan_data.get('progress', 0)
        message = scan_data.get('message', 'Unknown')
    
    return jsonify({
        'status': scan_data.get('status', 'unknown'),
        'progress': progress,
        'message': message,
        'results_count': len(scan_data.get('results', [])),
        'results': scan_data.get('results', [])[:50]  # First 50 results
    })

@app.route('/api/download/<scan_id>')
def download_results(scan_id):
    """Download results file"""
    with scan_lock:
        scan_data = scan_results.get(scan_id, {})
    
    if not scan_data or 'file_path' not in scan_data:
        return jsonify({'error': 'Results not available'}), 404
    
    file_path = scan_data['file_path']
    if os.path.exists(file_path):
        return send_file(file_path, as_attachment=True)
    else:
        return jsonify({'error': 'File not found'}), 404

@app.route('/api/recent')
def get_recent_scans():
    """Get recent scan results"""
    with scan_lock:
        recent_scans = []
        for scan_id, data in list(scan_results.items())[-10:]:  # Last 10 scans
            if data['status'] == 'completed':
                recent_scans.append({
                    'scan_id': scan_id,
                    'domain': data.get('domain', 'unknown'),
                    'results_count': len(data.get('results', [])),
                    'timestamp': data.get('start_time', 0)
                })
        
        return jsonify({'scans': recent_scans})

if __name__ == '__main__':
    # Create necessary directories
    os.makedirs('results', exist_ok=True)
    os.makedirs('wordlists', exist_ok=True)
    os.makedirs('templates', exist_ok=True)
    
    # Create default wordlist if not exists
    enumerator = SubdomainEnumerator(domain='example.com')
    enumerator.create_default_wordlist()
    
    # Create HTML template
    with open('templates/index.html', 'w', encoding='utf-8') as f:
        f.write("""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Kader11000 - Subdomain Enumerator</title>
    <style>
        :root {
            --hacker-green: #00ff00;
            --hacker-yellow: #ffff00;
            --dark-bg: #0a0a0a;
            --darker-bg: #050505;
            --border-color: #00ff00;
        }
        
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Courier New', monospace;
        }
        
        body {
            background-color: var(--dark-bg);
            color: var(--hacker-green);
            line-height: 1.6;
            padding: 20px;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        
        .banner {
            text-align: center;
            padding: 20px;
            margin-bottom: 30px;
            border: 2px solid var(--border-color);
            background: var(--darker-bg);
            position: relative;
            overflow: hidden;
        }
        
        .banner::before {
            content: '';
            position: absolute;
            top: 0;
            left: -100%;
            width: 100%;
            height: 100%;
            background: linear-gradient(90deg, transparent, rgba(0, 255, 0, 0.2), transparent);
            animation: scan 3s linear infinite;
        }
        
        @keyframes scan {
            0% { left: -100%; }
            100% { left: 100%; }
        }
        
        .banner h1 {
            font-size: 2.5em;
            color: var(--hacker-yellow);
            text-shadow: 0 0 10px var(--hacker-yellow);
            margin-bottom: 10px;
        }
        
        .banner p {
            color: var(--hacker-green);
            font-size: 1.1em;
        }
        
        .panel {
            background: var(--darker-bg);
            border: 1px solid var(--border-color);
            padding: 20px;
            margin-bottom: 20px;
            border-radius: 5px;
        }
        
        .panel h2 {
            color: var(--hacker-yellow);
            margin-bottom: 15px;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 10px;
        }
        
        .form-group {
            margin-bottom: 15px;
        }
        
        label {
            display: block;
            margin-bottom: 5px;
            color: var(--hacker-green);
            font-weight: bold;
        }
        
        input, select {
            width: 100%;
            padding: 10px;
            background: var(--dark-bg);
            border: 1px solid var(--border-color);
            color: var(--hacker-green);
            font-family: 'Courier New', monospace;
        }
        
        input:focus, select:focus {
            outline: none;
            border-color: var(--hacker-yellow);
            box-shadow: 0 0 10px var(--hacker-yellow);
        }
        
        button {
            background: var(--hacker-green);
            color: var(--dark-bg);
            border: none;
            padding: 12px 24px;
            font-family: 'Courier New', monospace;
            font-weight: bold;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        button:hover {
            background: var(--hacker-yellow);
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(0, 255, 0, 0.3);
        }
        
        .progress-bar {
            width: 100%;
            height: 20px;
            background: var(--dark-bg);
            border: 1px solid var(--border-color);
            margin: 10px 0;
            overflow: hidden;
        }
        
        .progress-fill {
            height: 100%;
            background: linear-gradient(45deg, var(--hacker-green), var(--hacker-yellow));
            width: 0%;
            transition: width 0.3s ease;
        }
        
        .results {
            max-height: 400px;
            overflow-y: auto;
            background: var(--dark-bg);
            padding: 15px;
            border: 1px solid var(--border-color);
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
        }
        
        .result-item {
            padding: 5px;
            border-bottom: 1px solid #00ff0033;
        }
        
        .result-item:last-child {
            border-bottom: none;
        }
        
        .status {
            padding: 10px;
            margin: 10px 0;
            border-left: 3px solid var(--hacker-green);
            background: var(--darker-bg);
        }
        
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        
        .stat-box {
            background: var(--darker-bg);
            padding: 15px;
            border: 1px solid var(--border-color);
            text-align: center;
        }
        
        .stat-number {
            font-size: 2em;
            color: var(--hacker-yellow);
            font-weight: bold;
        }
        
        .blink {
            animation: blink 1s infinite;
        }
        
        @keyframes blink {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }
        
        .terminal {
            background: #000;
            color: var(--hacker-green);
            padding: 15px;
            border: 1px solid var(--border-color);
            font-family: 'Courier New', monospace;
            height: 200px;
            overflow-y: auto;
            margin: 20px 0;
        }
        
        .log-entry {
            margin: 5px 0;
        }
        
        .timestamp {
            color: var(--hacker-yellow);
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="banner">
            <h1>KADER11000</h1>
            <p>Advanced Subdomain Enumeration Tool</p>
        </div>
        
        <div class="panel">
            <h2>Target Configuration</h2>
            <form id="scanForm">
                <div class="form-group">
                    <label for="domain">Target Domain:</label>
                    <input type="text" id="domain" name="domain" placeholder="example.com" required>
                </div>
                
                <div class="form-group">
                    <label for="threads">Threads:</label>
                    <input type="number" id="threads" name="threads" value="50" min="1" max="500">
                </div>
                
                <div class="form-group">
                    <label for="timeout">Timeout (seconds):</label>
                    <input type="number" id="timeout" name="timeout" value="3" min="1" max="10" step="0.5">
                </div>
                
                <div class="form-group">
                    <label for="custom_server">Custom Server (IP/URL):</label>
                    <input type="text" id="custom_server" name="custom_server" placeholder="192.168.1.100 or http://server.com">
                </div>
                
                <div class="form-group">
                    <label for="custom_dns">Custom DNS Server:</label>
                    <input type="text" id="custom_dns" name="custom_dns" placeholder="8.8.8.8">
                </div>
                
                <button type="submit">Start Enumeration</button>
            </form>
        </div>
        
        <div class="panel" id="progressPanel" style="display: none;">
            <h2>Scan Progress</h2>
            <div class="progress-bar">
                <div class="progress-fill" id="progressFill"></div>
            </div>
            <div class="status" id="statusMessage">Initializing...</div>
            
            <div class="stats">
                <div class="stat-box">
                    <div class="stat-number" id="subdomainsFound">0</div>
                    <div>Subdomains Found</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number" id="progressPercent">0%</div>
                    <div>Progress</div>
                </div>
            </div>
            
            <div class="terminal" id="terminal">
                <div class="log-entry"><span class="timestamp">[SYSTEM]</span> Ready to start scan...</div>
            </div>
        </div>
        
        <div class="panel" id="resultsPanel" style="display: none;">
            <h2>Scan Results</h2>
            <div class="results" id="resultsList"></div>
            <div style="margin-top: 15px;">
                <button onclick="downloadResults()" id="downloadBtn" style="display: none;">Download Results</button>
            </div>
        </div>
    </div>

    <script>
        let currentScanId = null;
        let refreshInterval = null;
        
        document.getElementById('scanForm').addEventListener('submit', function(e) {
            e.preventDefault();
            
            const formData = {
                domain: document.getElementById('domain').value,
                threads: parseInt(document.getElementById('threads').value),
                timeout: parseFloat(document.getElementById('timeout').value),
                custom_server: document.getElementById('custom_server').value,
                custom_dns: document.getElementById('custom_dns').value
            };
            
            startScan(formData);
        });
        
        function startScan(data) {
            fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(data)
            })
            .then(response => response.json())
            .then(data => {
                if (data.error) {
                    alert('Error: ' + data.error);
                    return;
                }
                
                currentScanId = data.scan_id;
                document.getElementById('progressPanel').style.display = 'block';
                document.getElementById('resultsPanel').style.display = 'block';
                addLog('Scan started with ID: ' + currentScanId);
                
                // Start polling for progress
                refreshInterval = setInterval(pollProgress, 2000);
                pollProgress();
            })
            .catch(error => {
                addLog('Error starting scan: ' + error);
            });
        }
        
        function pollProgress() {
            if (!currentScanId) return;
            
            fetch('/api/scan/' + currentScanId)
            .then(response => response.json())
            .then(data => {
                if (data.error) {
                    addLog('Error: ' + data.error);
                    clearInterval(refreshInterval);
                    return;
                }
                
                // Update progress
                document.getElementById('progressFill').style.width = data.progress + '%';
                document.getElementById('progressPercent').textContent = data.progress + '%';
                document.getElementById('statusMessage').textContent = data.message;
                document.getElementById('subdomainsFound').textContent = data.results_count;
                
                // Update results
                if (data.results.length > 0) {
                    const resultsList = document.getElementById('resultsList');
                    resultsList.innerHTML = data.results.map(sub => 
                        `<div class="result-item">${sub}</div>`
                    ).join('');
                }
                
                // Handle completion
                if (data.status === 'completed') {
                    clearInterval(refreshInterval);
                    document.getElementById('downloadBtn').style.display = 'block';
                    addLog('Scan completed successfully!');
                } else if (data.status === 'error') {
                    clearInterval(refreshInterval);
                    addLog('Scan failed: ' + data.message);
                }
            })
            .catch(error => {
                addLog('Error polling progress: ' + error);
            });
        }
        
        function downloadResults() {
            if (!currentScanId) return;
            
            window.location.href = '/api/download/' + currentScanId;
        }
        
        function addLog(message) {
            const terminal = document.getElementById('terminal');
            const timestamp = new Date().toLocaleTimeString();
            terminal.innerHTML += `<div class="log-entry"><span class="timestamp">[${timestamp}]</span> ${message}</div>`;
            terminal.scrollTop = terminal.scrollHeight;
        }
        
        // Add some cool terminal effects
        setInterval(() => {
            const elements = document.querySelectorAll('.blink');
            elements.forEach(el => {
                el.classList.toggle('blink');
            });
        }, 1000);
    </script>
</body>
</html>""")
    
    print("Starting Kader11000 Subdomain Enumerator...")
    print("Access the web interface at: http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)