"""
VALLAINS PRO - Advanced Security Scanner v4.0
Public Version - No Login Required
"""

import os
import secrets
import time
import logging
from datetime import datetime, timezone
from collections import defaultdict

import requests
import dns.resolver
import whois as whois_lib
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import ssl
import socket

from flask import Flask, render_template, request, jsonify, abort, send_from_directory
from flask_cors import CORS

# =============================================================================
# APP CONFIGURATION
# =============================================================================

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# Security headers
@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://fonts.googleapis.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self' https://accounts.google.com;"
    return response

CORS(app)

# =============================================================================
# DDoS PROTECTION & RATE LIMITING
# =============================================================================

class DDoSProtection:
    def __init__(self):
        self.requests = defaultdict(list)
        self.blocked_ips = set()
        self.rate_limit = 100
        self.block_duration = 300
        
    def is_allowed(self, ip):
        if ip in self.blocked_ips:
            return False
        now = time.time()
        self.requests[ip] = [t for t in self.requests[ip] if now - t < 60]
        if len(self.requests[ip]) >= self.rate_limit:
            self.blocked_ips.add(ip)
            logging.warning(f"IP {ip} blocked for DDoS")
            return False
        self.requests[ip].append(now)
        return True

ddos = DDoSProtection()

def rate_limit(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        ip = ip.split(',')[0].strip() if ip else '127.0.0.1'
        if not ddos.is_allowed(ip):
            return jsonify({'error': 'تم تجاوز الحد المسموح. انتظر قليلاً.'}), 429
        return f(*args, **kwargs)
    return decorated

# =============================================================================
# ROUTES
# =============================================================================

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scanner')
def scanner():
    return render_template('scanner.html')

@app.route('/api/scan', methods=['POST'])
@rate_limit
def api_scan():
    data = request.get_json() or {}
    target = data.get('target', '').strip()
    scan_type = data.get('type', 'comprehensive')
    
    if not target:
        return jsonify({'error': 'الرجاء إدخال هدف للفحص'}), 400
    
    try:
        results = perform_scan(target, scan_type)
        return jsonify({'success': True, 'results': results})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/quick-scan', methods=['POST'])
@rate_limit
def api_quick_scan():
    data = request.get_json() or {}
    target = data.get('target', '').strip()
    
    if not target:
        return jsonify({'error': 'الرجاء إدخال هدف'}), 400
    
    try:
        results = perform_scan(target, 'comprehensive')
        return jsonify({'success': True, 'results': results})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# =============================================================================
# REAL SCANNING ENGINE
# =============================================================================

def perform_scan(target, scan_type):
    """Real working scanner - 100%"""
    results = {
        'target': target,
        'scan_type': scan_type,
        'timestamp': datetime.utcnow().isoformat(),
        'status': 'completed'
    }
    
    target = target.replace('https://', '').replace('http://', '').split('/')[0]
    
    # DNS Resolution
    try:
        ip = socket.gethostbyname(target)
        results['dns'] = {'resolved': True, 'ip': ip, 'hostname': target}
    except Exception as e:
        results['dns'] = {'resolved': False, 'error': str(e)}
        return results
    
    # GeoIP
    try:
        resp = requests.get(f'http://ip-api.com/json/{ip}?fields=status,country,regionName,city,zip,lat,lon,timezone,isp,org,as,query,hosting', timeout=10)
        if resp.status_code == 200:
            geo = resp.json()
            if geo.get('status') == 'success':
                results['geoip'] = {
                    'country': geo.get('country'),
                    'region': geo.get('regionName'),
                    'city': geo.get('city'),
                    'isp': geo.get('isp'),
                    'org': geo.get('org'),
                    'as': geo.get('as'),
                    'hosting': geo.get('hosting', False),
                    'timezone': geo.get('timezone')
                }
    except Exception as e:
        results['geoip'] = {'error': str(e)}
    
    # DNS Records
    dns_records = {}
    for rtype in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']:
        try:
            answers = dns.resolver.resolve(target, rtype, lifetime=5)
            dns_records[rtype] = [str(r).rstrip('.') for r in answers]
        except:
            dns_records[rtype] = []
    results['dns_records'] = dns_records
    
    # WHOIS
    try:
        w = whois_lib.whois(target)
        results['whois'] = {
            'domain': str(w.domain_name) if w.domain_name else target,
            'registrar': w.registrar or 'غير معروف',
            'creation_date': str(w.creation_date)[:19] if w.creation_date else None,
            'expiration_date': str(w.expiration_date)[:19] if w.expiration_date else None,
            'name_servers': [str(ns) for ns in (w.name_servers or [])][:5],
            'status': w.status if isinstance(w.status, str) else (w.status[0] if w.status else None)
        }
    except Exception as e:
        results['whois'] = {'error': str(e)}
    
    # SSL Certificate
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((target, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(der_cert, default_backend())
                
                subject = {}
                for attr in cert.subject:
                    try:
                        subject[attr.oid._name] = attr.value
                    except:
                        pass
                
                issuer = {}
                for attr in cert.issuer:
                    try:
                        issuer[attr.oid._name] = attr.value
                    except:
                        pass
                
                results['ssl'] = {
                    'subject_cn': subject.get('CN', 'غير معروف'),
                    'issuer_cn': issuer.get('CN', 'غير معروف'),
                    'valid_from': cert.not_valid_before_utc.isoformat(),
                    'valid_until': cert.not_valid_after_utc.isoformat(),
                    'days_remaining': (cert.not_valid_after_utc - datetime.now(timezone.utc)).days,
                    'is_expired': (cert.not_valid_after_utc < datetime.now(timezone.utc)),
                    'tls_version': ssock.version(),
                    'cipher': ssock.cipher()[0] if ssock.cipher() else 'غير معروف'
                }
    except Exception as e:
        results['ssl'] = {'error': str(e), 'https_available': False}
    
    # Subdomains
    try:
        resp = requests.get(
            f'https://crt.sh/?q={target}&output=json',
            timeout=20,
            headers={'User-Agent': 'Vallains-Scanner/4.0'}
        )
        if resp.status_code == 200:
            data = resp.json()
            subs = set()
            for entry in data[:200]:
                names = (entry.get('name_value', '') or '').split('\n')
                for n in names:
                    n = n.strip().lower()
                    if n.endswith(target) and '*' not in n and n != target:
                        subs.add(n)
            results['subdomains'] = list(subs)[:100]
            results['subdomains_count'] = len(subs)
    except Exception as e:
        results['subdomains'] = {'error': str(e)}
    
    # Security Headers
    try:
        resp = requests.get(
            f'https://{target}',
            timeout=10,
            verify=False,
            headers={'User-Agent': 'Vallains-Scanner/4.0'}
        )
        headers = dict(resp.headers)
        
        security_headers = {
            'X-Frame-Options': headers.get('X-Frame-Options', '❌ غير موجود'),
            'X-XSS-Protection': headers.get('X-XSS-Protection', '❌ غير موجود'),
            'X-Content-Type-Options': headers.get('X-Content-Type-Options', '❌ غير موجود'),
            'Strict-Transport-Security': headers.get('Strict-Transport-Security', '❌ غير موجود'),
            'Content-Security-Policy': headers.get('Content-Security-Policy', '❌ غير موجود'),
            'Referrer-Policy': headers.get('Referrer-Policy', '❌ غير موجود'),
            'Server': headers.get('Server', 'غير معروف')
        }
        results['security_headers'] = security_headers
    except Exception as e:
        results['security_headers'] = {'error': str(e)}
    
    # Port Scan
    common_ports = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
        80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
        587: 'SMTP-TLS', 993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL',
        1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
        5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
        8888: 'HTTP-Alt2', 9200: 'Elasticsearch', 27017: 'MongoDB'
    }
    
    open_ports = []
    for port, service in common_ports.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append({'port': port, 'service': service, 'status': 'open'})
            sock.close()
        except:
            pass
    
    results['ports'] = open_ports
    results['ports_count'] = len(open_ports)
    
    # Vulnerabilities
    vulns = []
    paths_to_check = [
        ('/.git/config', 'Git Config', 'critical'),
        ('/.env', 'Environment File', 'critical'),
        ('/wp-config.php', 'WordPress Config', 'high'),
        ('/admin/', 'Admin Panel', 'medium'),
        ('/debug/', 'Debug Mode', 'high'),
        ('/phpinfo.php', 'PHPInfo', 'high'),
        ('/server-status', 'Apache Status', 'medium'),
        ('/.DS_Store', 'macOS Metadata', 'low'),
        ('/backup/', 'Backup Directory', 'high'),
        ('/config/', 'Config Directory', 'medium')
    ]
    
    for path, name, severity in paths_to_check:
        try:
            resp = requests.get(
                f'https://{target}{path}',
                timeout=5,
                verify=False,
                allow_redirects=False
            )
            if resp.status_code == 200:
                vulns.append({
                    'path': path,
                    'name': name,
                    'severity': severity,
                    'status': 'found'
                })
        except:
            pass
    
    results['vulnerabilities'] = vulns
    results['vulns_count'] = len(vulns)
    
    # Email Security
    email_records = {}
    
    try:
        spf_records = dns.resolver.resolve(target, 'TXT', lifetime=5)
        for r in spf_records:
            txt = str(r)
            if 'v=spf1' in txt:
                email_records['spf'] = txt
                break
        if 'spf' not in email_records:
            email_records['spf'] = '❌ غير موجود'
    except:
        email_records['spf'] = '❌ غير موجود'
    
    try:
        dmarc_records = dns.resolver.resolve(f'_dmarc.{target}', 'TXT', lifetime=5)
        for r in dmarc_records:
            txt = str(r)
            if 'v=DMARC1' in txt:
                email_records['dmarc'] = txt
                break
        if 'dmarc' not in email_records:
            email_records['dmarc'] = '❌ غير موجود'
    except:
        email_records['dmarc'] = '❌ غير موجود'
    
    results['email_security'] = email_records
    
    # DNSBL Check
    try:
        ip_parts = ip.split('.')
        reversed_ip = '.'.join(reversed(ip_parts))
        
        dnsbl_servers = ['zen.spamhaus.org', 'bl.spamcop.net', 'b.barracudacentral.org']
        
        dnsbl_results = []
        for server in dnsbl_servers:
            try:
                query = f'{reversed_ip}.{server}'
                answers = dns.resolver.resolve(query, 'A', lifetime=3)
                dnsbl_results.append({'server': server, 'listed': True, 'ip_returned': str(answers[0])})
            except:
                dnsbl_results.append({'server': server, 'listed': False})
        
        results['dnsbl'] = dnsbl_results
        results['dnsbl_listed'] = sum(1 for r in dnsbl_results if r['listed'])
    except:
        results['dnsbl'] = []
        results['dnsbl_listed'] = 0
    
    return results

@app.errorhandler(429)
def rate_limited(e):
    return jsonify({'error': 'تجاوزت الحد المسموح. انتظر قليلاً.'}), 429

@app.errorhandler(500)
def server_error(e):
    return jsonify({'error': 'خطأ في السيرفر'}), 500

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)