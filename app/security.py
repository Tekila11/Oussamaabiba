"""Security functions and middleware."""
import time
import secrets
from functools import wraps
from collections import defaultdict

from flask import request, jsonify, flash, redirect, url_for, session
import bleach

from app.config import Config


# Rate limiting storage
rate_limit_storage = defaultdict(list)
login_attempts = defaultdict(lambda: {'count': 0, 'last_attempt': 0})


def rate_limit(max_requests=60, window=60):
    """Rate limiting decorator."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr
            now = time.time()
            
            # Clean old entries
            rate_limit_storage[client_ip] = [
                timestamp for timestamp in rate_limit_storage[client_ip]
                if now - timestamp < window
            ]
            
            # Check limit
            if len(rate_limit_storage[client_ip]) >= max_requests:
                if request.is_json:
                    return jsonify({'error': 'Rate limit exceeded'}), 429
                flash('Too many requests. Please try again later.', 'error')
                return redirect(request.url)
            
            # Record this request
            rate_limit_storage[client_ip].append(now)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def check_login_attempts(ip_address):
    """Check if IP is blocked due to too many login attempts."""
    now = time.time()
    attempts = login_attempts[ip_address]
    
    # Reset if block period has passed
    if now - attempts['last_attempt'] > Config.LOGIN_BLOCK_DURATION:
        attempts['count'] = 0
    
    return attempts['count'] >= Config.LOGIN_RATE_LIMIT


def record_login_attempt(ip_address, success=False):
    """Record a login attempt."""
    now = time.time()
    attempts = login_attempts[ip_address]
    
    if success:
        # Reset on successful login
        attempts['count'] = 0
    else:
        # Increment failed attempts
        attempts['count'] += 1
        attempts['last_attempt'] = now


def sanitize_input(text, allow_html=False):
    """Sanitize user input."""
    if not text:
        return ""
    
    # Remove null bytes and control characters
    text = ''.join(char for char in text if ord(char) >= 32 or char in '\t\n\r')
    
    if allow_html:
        allowed_tags = ['p', 'br', 'strong', 'em', 'u']
        text = bleach.clean(text, tags=allowed_tags, strip=True)
    else:
        text = bleach.clean(text, tags=[], strip=True)
    
    return text.strip()


def generate_csrf_token():
    """Generate CSRF token."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


def validate_csrf_token(token):
    """Validate CSRF token."""
    return token and token == session.get('csrf_token')


def validate_file_upload(file):
    """Validate uploaded file."""
    if not file or not file.filename:
        return False, "No file selected"
    
    # Check file extension
    if '.' not in file.filename:
        return False, "File must have an extension"
    
    ext = file.filename.rsplit('.', 1)[1].lower()
    if ext not in Config.ALLOWED_EXTENSIONS:
        return False, f"File type not allowed. Allowed types: {', '.join(Config.ALLOWED_EXTENSIONS)}"
    
    # Check MIME type
    if hasattr(file, 'mimetype') and file.mimetype not in Config.ALLOWED_MIMES:
        return False, "Invalid file type"
    
    return True, "Valid file"


def secure_filename(filename):
    """Make filename secure."""
    import re
    import unicodedata
    
    # Remove path separators
    filename = filename.replace('/', '').replace('\\', '')
    
    # Normalize unicode
    filename = unicodedata.normalize('NFKD', filename).encode('ascii', 'ignore').decode('ascii')
    
    # Keep only alphanumeric, dots, hyphens, and underscores
    filename = re.sub(r'[^a-zA-Z0-9._-]', '', filename)
    
    # Limit length
    if len(filename) > 255:
        name, ext = filename.rsplit('.', 1)
        filename = name[:250] + '.' + ext
    
    return filename


def generate_unique_filename(original_filename):
    """Generate unique filename."""
    import os
    import uuid
    
    name, ext = os.path.splitext(secure_filename(original_filename))
    unique_id = str(uuid.uuid4())[:8]
    return f"{name}_{unique_id}{ext}"


def register_security_middleware(app):
    """Register security middleware."""
    
    @app.before_request
    def security_middleware():
        """Security checks before each request."""
# Force HTTPS in production only (disabled in development)
        if not request.is_secure and not app.debug and app.config.get('FORCE_HTTPS', False):
            if request.headers.get('X-Forwarded-Proto') != 'https':
                return redirect(request.url.replace('http://', 'https://'))
        
        # Check login attempts for auth endpoints
        if request.endpoint and request.endpoint.startswith('auth.'):
            if check_login_attempts(request.remote_addr):
                if request.is_json:
                    return jsonify({'error': 'Too many login attempts. Please try again later.'}), 429
                flash('Too many login attempts. Please try again later.', 'error')
                return redirect(url_for('main.index'))
    
    @app.after_request
    def add_security_headers(response):
        """Add security headers to responses."""
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        
        if request.is_secure:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        
        # Content Security Policy
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
            "img-src 'self' data: https:; "
            "font-src 'self' https://cdnjs.cloudflare.com; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
        response.headers['Content-Security-Policy'] = csp
        
        return response
    
    @app.context_processor
    def inject_csrf_token():
        """Inject CSRF token into templates."""
        return dict(csrf_token=generate_csrf_token)