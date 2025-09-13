from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash, g, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import math
import os
import uuid
import datetime
import sqlite3
import re
import pyotp
import qrcode
from io import BytesIO
import base64
import jwt
from PIL import Image, ExifTags
import logging
import hashlib
import secrets
import time
from collections import defaultdict
import bleach

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler("app.log"), logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__, static_folder='static', static_url_path='/static')

# Configuration
class Config:
    # General settings
    APP_NAME = "Oussama ABIBA Photography Admin"
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    DATABASE = os.path.join(os.path.dirname(__file__), 'photography.db')
    
    # File uploads
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'static/uploads')
    THUMBNAILS_FOLDER = os.path.join(UPLOAD_FOLDER, 'thumbnails')
    ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}
    ALLOWED_MIMES = {'image/jpeg', 'image/png', 'image/webp'}
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024  # 20MB max upload size
    
    # Security settings (Enhanced)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = datetime.timedelta(hours=2)
    JWT_EXPIRATION_DELTA = datetime.timedelta(minutes=30)
    PASSWORD_MIN_LENGTH = 14  # Increased from 12
    
    # Rate limiting
    LOGIN_RATE_LIMIT = 5  # attempts
    LOGIN_BLOCK_DURATION = 900  # 15 minutes in seconds
    API_RATE_LIMIT = 60  # requests per minute
    
    # Create necessary directories
    @classmethod
    def init_folders(cls):
        os.makedirs(cls.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(cls.THUMBNAILS_FOLDER, exist_ok=True)

app.config.from_object(Config)
Config.init_folders()

# Rate limiting storage (use Redis in production)
rate_limit_storage = defaultdict(list)
login_attempts = defaultdict(lambda: {'count': 0, 'last_attempt': 0})

# Security Functions
def rate_limit(max_requests: int = 60, window: int = 60):
    """Rate limiting decorator"""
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

def check_login_attempts(identifier: str) -> bool:
    """Enhanced login attempt checking"""
    now = time.time()
    attempt_data = login_attempts[identifier]
    
    # Reset if block duration has passed
    if now - attempt_data['last_attempt'] > app.config['LOGIN_BLOCK_DURATION']:
        attempt_data['count'] = 0
    
    return attempt_data['count'] < app.config['LOGIN_RATE_LIMIT']

def record_login_attempt(identifier: str, success: bool = False):
    """Record login attempt"""
    now = time.time()
    
    if success:
        login_attempts[identifier] = {'count': 0, 'last_attempt': now}
    else:
        login_attempts[identifier]['count'] += 1
        login_attempts[identifier]['last_attempt'] = now

def validate_password_security(password: str) -> tuple[bool, list[str]]:
    """Enhanced password security validation"""
    errors = []
    
    if len(password) < app.config['PASSWORD_MIN_LENGTH']:
        errors.append(f"Password must be at least {app.config['PASSWORD_MIN_LENGTH']} characters")
    
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain uppercase letters")
    
    if not re.search(r'[a-z]', password):
        errors.append("Password must contain lowercase letters")
    
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain numbers")
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append("Password must contain special characters")
    
    # Check for repeated characters
    if re.search(r'(.)\1{2,}', password):
        errors.append("Password contains too many repeated characters")
    
    # Check against common passwords
    common_passwords = {
        'password123', 'admin123456', 'qwerty123456', 'password1234',
        'administrator', 'letmein123', 'welcome123'
    }
    if password.lower() in common_passwords:
        errors.append("Password is too common")
    
    return len(errors) == 0, errors

def sanitize_input(text: str, allow_html: bool = False) -> str:
    """Sanitize user input"""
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

def secure_file_validator(file) -> tuple[bool, str]:
    """Enhanced file validation"""
    if not file or not file.filename:
        return False, "No file provided"
    
    # Check file size
    file.seek(0, 2)
    size = file.tell()
    file.seek(0)
    
    if size > app.config['MAX_CONTENT_LENGTH']:
        return False, "File too large (max 20MB)"
    
    if size == 0:
        return False, "Empty file not allowed"
    
    # Extension validation
    if not allowed_file(file.filename):
        return False, "Invalid file extension"
    
    # Basic content validation (read first few bytes)
    try:
        header = file.read(100)
        file.seek(0)
        
        # Check for image headers
        jpg_header = header.startswith(b'\xff\xd8\xff')
        png_header = header.startswith(b'\x89PNG\r\n\x1a\n')
        webp_header = b'WEBP' in header[:20]
        
        if not (jpg_header or png_header or webp_header):
            return False, "Invalid image file format"
            
    except Exception:
        return False, "File validation failed"
    
    return True, "Valid"

def basic_malware_check(file_path: str) -> bool:
    """Basic malware detection"""
    try:
        size = os.path.getsize(file_path)
        if size == 0 or size > 50 * 1024 * 1024:
            return False
        
        with open(file_path, 'rb') as f:
            header = f.read(100)
            
            # Check for executable signatures
            pe_signature = b'\x4d\x5a'
            elf_signature = b'\x7f\x45\x4c\x46'
            
            if pe_signature in header or elf_signature in header:
                return False
                
        return True
    except Exception:
        return False

# Security Middleware
@app.before_request
def security_middleware():
    """Security middleware for all requests"""
    # Force HTTPS in production
    if not request.is_secure and not app.debug and request.headers.get('X-Forwarded-Proto') != 'https':
        return redirect(request.url.replace('http://', 'https://'))
    
    # Enhanced CSRF protection
    if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
        # Skip CSRF for login endpoint to avoid chicken-egg problem
        if request.endpoint != 'admin_login':
            token = (
                request.headers.get('X-CSRFToken') or 
                request.form.get('csrf_token') or
                (request.json.get('csrf_token') if request.is_json else None)
            )
            
            if not validate_csrf_token(token):
                if request.is_json:
                    return jsonify({'error': 'CSRF token invalid'}), 403
                else:
                    flash('Security token invalid. Please try again.', 'error')
                    return redirect(request.referrer or url_for('index'))

@app.after_request
def add_security_headers(response):
    """Add security headers to all responses"""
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

# Database connection
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            app.config['DATABASE'],
            detect_types=sqlite3.PARSE_DECLTYPES,
            check_same_thread=False,
            timeout=10.0
        )
        g.db.row_factory = sqlite3.Row
        
        # Enable security features
        g.db.execute('PRAGMA foreign_keys = ON')
        g.db.execute('PRAGMA journal_mode = WAL')
        
    return g.db

def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

app.teardown_appcontext(close_db)

# Initialize database with enhanced security
def init_db():
    with app.app_context():
        db = get_db()
        
        cursor = db.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        tables_exist = cursor.fetchone() is not None
        
        if not tables_exist:
            with app.open_resource('schema.sql') as f:
                db.executescript(f.read().decode('utf8'))
            
            # Generate secure admin password
            default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
            hashed_password = generate_password_hash(default_password)
            
            cursor.execute(
                "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                ('admin', hashed_password, 1, datetime.datetime.now())
            )
            db.commit()
            
            print("\n===== INITIAL ADMIN CREDENTIALS =====")
            print(f"Username: admin")
            print(f"Password: {default_password}")
            print("IMPORTANT: Change this password immediately after first login!")
            print("=====================================\n")
        else:
            cursor.execute("SELECT id FROM users WHERE username = 'admin'")
            user_exists = cursor.fetchone() is not None
            
            if not user_exists:
                default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
                hashed_password = generate_password_hash(default_password)
                
                cursor.execute(
                    "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                    ('admin', hashed_password, 1, datetime.datetime.now())
                )
                db.commit()
                
                print("\n===== INITIAL ADMIN CREDENTIALS =====")
                print(f"Username: admin")
                print(f"Password: {default_password}")
                print("IMPORTANT: Change this password immediately after first login!")
                print("=====================================\n")

# Authentication decorators
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        
        if not user or not user['is_admin']:
            flash('You do not have permission to access this page', 'error')
            return redirect(url_for('admin_login'))
        
        return f(*args, **kwargs)
    return decorated_function

# File handling helpers
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

def save_uploaded_file(file):
    # Validate file first
    valid, message = secure_file_validator(file)
    if not valid:
        raise ValueError(message)
    
    # Generate unique filename
    original_filename = secure_filename(file.filename)
    file_ext = original_filename.rsplit('.', 1)[1].lower()
    unique_filename = f"{uuid.uuid4().hex}.{file_ext}"
    
    # Save file
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
    file.save(file_path)
    
    # Basic malware check
    if not basic_malware_check(file_path):
        os.remove(file_path)
        raise ValueError("File failed security check")
    
    # Create thumbnail
    create_thumbnail(file_path, unique_filename)
    
    return unique_filename

def create_thumbnail(file_path, filename):
    try:
        with Image.open(file_path) as img:
            # Handle EXIF orientation
            try:
                for orientation in ExifTags.TAGS.keys():
                    if ExifTags.TAGS[orientation] == 'Orientation':
                        break
                
                exif = img._getexif()
                if exif is not None and orientation in exif:
                    if exif[orientation] == 2:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT)
                    elif exif[orientation] == 3:
                        img = img.transpose(Image.ROTATE_180)
                    elif exif[orientation] == 4:
                        img = img.transpose(Image.FLIP_TOP_BOTTOM)
                    elif exif[orientation] == 5:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_90)
                    elif exif[orientation] == 6:
                        img = img.transpose(Image.ROTATE_270)
                    elif exif[orientation] == 7:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_270)
                    elif exif[orientation] == 8:
                        img = img.transpose(Image.ROTATE_90)
            except (AttributeError, KeyError, IndexError):
                pass
            
            # Create thumbnail
            img.thumbnail((300, 300))
            thumbnail_path = os.path.join(app.config['THUMBNAILS_FOLDER'], filename)
            img.save(thumbnail_path, quality=85, optimize=True)
    except Exception as e:
        logger.error(f"Error creating thumbnail: {str(e)}")

# Security token functions
def generate_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def validate_csrf_token(form_token):
    if not form_token or form_token != session.get('csrf_token'):
        return False
    return True

def generate_jwt_token(user_id):
    payload = {
        'user_id': user_id,
        'exp': datetime.datetime.utcnow() + app.config['JWT_EXPIRATION_DELTA'],
        'iat': datetime.datetime.utcnow(),
        'jti': str(uuid.uuid4())
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')

def validate_jwt_token(token):
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        db = get_db()
        blacklisted = db.execute("SELECT * FROM jwt_blacklist WHERE jti = ?", (payload.get('jti'),)).fetchone()
        if blacklisted:
            return None
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

# 2FA functions
def generate_qr_code(username, totp_secret):
    totp = pyotp.TOTP(totp_secret)
    uri = totp.provisioning_uri(username, issuer_name=app.config['APP_NAME'])
    
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = BytesIO()
    img.save(buffered)
    return base64.b64encode(buffered.getvalue()).decode('utf-8')

# Helper functions
def format_file_size(bytes):
    if bytes == 0:
        return "0 Bytes"
    
    sizes = ["Bytes", "KB", "MB", "GB", "TB"]
    i = int(math.floor(math.log(bytes, 1024)))
    p = math.pow(1024, i)
    s = round(bytes / p, 2)
    
    return f"{s} {sizes[i]}"

def ensure_directories():
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    uploads_dir = os.path.join(static_dir, 'uploads')
    thumbnails_dir = os.path.join(uploads_dir, 'thumbnails')
    img_dir = os.path.join(static_dir, 'img')
    
    os.makedirs(static_dir, exist_ok=True)
    os.makedirs(uploads_dir, exist_ok=True)
    os.makedirs(thumbnails_dir, exist_ok=True)
    os.makedirs(img_dir, exist_ok=True)
    
    # Create placeholder images if they don't exist
    placeholder_path = os.path.join(img_dir, 'placeholder-1.jpg')
    if not os.path.exists(placeholder_path):
        try:
            from PIL import Image, ImageDraw
            img = Image.new('RGB', (800, 600), color=(20, 20, 20))
            d = ImageDraw.Draw(img)
            img.save(placeholder_path)
            
            for i in range(2, 7):
                img.save(os.path.join(img_dir, f'placeholder-{i}.jpg'))
                
            for i in range(1, 4):
                client_img = Image.new('RGB', (100, 100), color=(30, 30, 30))
                client_img.save(os.path.join(img_dir, f'client-{i}.jpg'))
                
            about_img = Image.new('RGB', (600, 800), color=(30, 30, 30))
            about_img.save(os.path.join(img_dir, 'about.jpg'))
            
        except ImportError:
            logger.warning("Pillow not available, skipping placeholder image creation")

def update_schema_if_needed():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='testimonials'")
        if cursor.fetchone() is None:
            cursor.execute('''
                CREATE TABLE testimonials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    text TEXT NOT NULL,
                    image TEXT,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP
                )
            ''')
            
            default_testimonials = [
                ('Sophia Laurent', 'Marketing Director, Royal Mansour Marrakech', 
                 'Oussama\'s unique perspective transformed our hotel\'s visual identity. His ability to capture the essence of Moroccan hospitality while maintaining a contemporary aesthetic has been invaluable for our marketing efforts.',
                 None, datetime.datetime.now()),
                ('Karim El Fassi', 'Principal Architect, Atlas Design Studio',
                 'Our architectural project in the Atlas Mountains required a photographer who understood both modern design principles and traditional Moroccan aesthetics. Oussama delivered beyond our expectations.',
                 None, datetime.datetime.now()),
                ('Emma Johnson', 'Private Client, London',
                 'The photography for our family\'s visit to Morocco captured the magic of our journey in ways we couldn\'t have imagined. These images will be treasured for generations to come.',
                 None, datetime.datetime.now())
            ]
            
            cursor.executemany(
                "INSERT INTO testimonials (name, title, text, image, created_at) VALUES (?, ?, ?, ?, ?)",
                default_testimonials
            )
            
            db.commit()

# Context processors
@app.context_processor
def inject_data():
    return {
        'current_year': datetime.datetime.now().year
    }

@app.context_processor
def inject_csrf_token():
    def _csrf_token():
        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_hex(32)
        return session['csrf_token']
    return dict(csrf_token=_csrf_token)

# Routes
@app.route('/admin/login', methods=['GET', 'POST'])
@rate_limit(max_requests=10, window=300)  # 10 attempts per 5 minutes
def admin_login():
    if 'user_id' in session:
        return redirect(url_for('admin_dashboard'))
    
    if request.method == 'GET':
        return render_template('admin-login.html')
    
    # Process login
    if request.is_json:
        data = request.get_json()
        username = sanitize_input(data.get('username', ''))
        password = data.get('password', '')
        two_factor_code = sanitize_input(data.get('two_factor_code', ''))
    else:
        username = sanitize_input(request.form.get('username', ''))
        password = request.form.get('password', '')
        two_factor_code = sanitize_input(request.form.get('two_factor_code', ''))
    
    # Validate inputs
    if not username or not password:
        error_msg = 'Username and password are required'
        if request.is_json:
            return jsonify({'error': error_msg}), 400
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check rate limiting
    client_ip = request.remote_addr
    if not check_login_attempts(client_ip) or not check_login_attempts(username):
        error_msg = 'Too many login attempts. Please try again later.'
        if request.is_json:
            return jsonify({'error': error_msg}), 429
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Get user
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    
    # Verify credentials
    if not user or not check_password_hash(user['password'], password):
        record_login_attempt(client_ip, False)
        record_login_attempt(username, False)
        
        error_msg = 'Invalid username or password'
        if request.is_json:
            return jsonify({'error': error_msg}), 401
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check 2FA if enabled
    if user['two_factor_enabled']:
        if not two_factor_code:
            error_msg = '2FA code required'
            if request.is_json:
                return jsonify({'error': error_msg, 'require_2fa': True}), 400
            flash('Please enter your 2FA code', 'error')
            return render_template('admin-login.html', require_2fa=True)
        
        totp = pyotp.TOTP(user['two_factor_secret'])
        if not totp.verify(two_factor_code):
            record_login_attempt(client_ip, False)
            record_login_attempt(username, False)
            
            error_msg = 'Invalid 2FA code'
            if request.is_json:
                return jsonify({'error': error_msg}), 401
            flash(error_msg, 'error')
            return render_template('admin-login.html', require_2fa=True)
    
    # Login successful
    record_login_attempt(client_ip, True)
    record_login_attempt(username, True)
    
    session.clear()
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['is_admin'] = user['is_admin']
    session.permanent = True
    
    # Update last login
    db.execute(
        'UPDATE users SET last_login = ?, last_ip = ? WHERE id = ?',
        (datetime.datetime.now(), client_ip, user['id'])
    )
    db.commit()
    
    generate_csrf_token()
    
    if request.is_json:
        return jsonify({
            'success': True,
            'redirect': url_for('admin_dashboard')
        })
    
    next_page = request.args.get('next')
    if not next_page or not next_page.startswith('/'):
        next_page = url_for('admin_dashboard')
    
    return redirect(next_page)

@app.route('/admin/logout')
def admin_logout():
    token = request.cookies.get('jwt_token')
    if token:
        try:
            payload = validate_jwt_token(token)
            if payload:
                db = get_db()
                db.execute("INSERT INTO jwt_blacklist (jti, blacklisted_at) VALUES (?, ?)",
                          (payload.get('jti'), datetime.datetime.utcnow()))
                db.commit()
        except:
            pass
    
    session.clear()
    flash('You have been logged out successfully', 'success')
    return redirect(url_for('admin_login'))

@app.route('/admin/dashboard')
@login_required
def admin_dashboard():
    db = get_db()
    
    stats = db.execute('''
        SELECT 
            COUNT(*) as total_photos,
            (SELECT COUNT(*) FROM categories) as total_categories,
            SUM(views) as total_views
        FROM photos
    ''').fetchone()
    
    storage_used = 0
    for root, dirs, files in os.walk(app.config['UPLOAD_FOLDER']):
        for file in files:
            file_path = os.path.join(root, file)
            if os.path.isfile(file_path):
                storage_used += os.path.getsize(file_path)
    
    formatted_stats = {
        'total_photos': stats['total_photos'] or 0,
        'total_categories': stats['total_categories'] or 0,
        'total_views': stats['total_views'] or 0,
        'storage_used': format_file_size(storage_used)
    }
    
    recent_photos = db.execute('''
        SELECT p.id, p.filename, p.title, c.name as category_name
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        ORDER BY p.created_at DESC
        LIMIT 6
    ''').fetchall()
    
    categories = db.execute('SELECT * FROM categories ORDER BY name').fetchall()
    
    return render_template('admin-dashboard.html', 
                          stats=formatted_stats,
                          recent_photos=recent_photos,
                          categories=categories)

@app.route('/admin/photos')
@login_required
def admin_photos():
    db = get_db()
    
    page = request.args.get('page', 1, type=int)
    per_page = 12
    
    total = db.execute('SELECT COUNT(*) as count FROM photos').fetchone()['count']
    total_pages = (total + per_page - 1) // per_page
    offset = (page - 1) * per_page
    
    photos = db.execute('''
        SELECT p.id, p.filename, p.title, p.description, p.featured, p.views, p.created_at,
               c.id as category_id, c.name as category_name
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        ORDER BY p.created_at DESC
        LIMIT ? OFFSET ?
    ''', (per_page, offset)).fetchall()
    
    categories = db.execute('SELECT * FROM categories ORDER BY name').fetchall()
    
    return render_template('admin-photos.html',
                          photos=photos,
                          categories=categories,
                          pagination={
                              'page': page,
                              'per_page': per_page,
                              'total': total,
                              'pages': total_pages
                          })

@app.route('/admin/photos/new')
@login_required
def admin_photos_new():
    db = get_db()
    categories = db.execute('SELECT * FROM categories ORDER BY name').fetchall()
    return render_template('admin-photos-new.html', categories=categories)

@app.route('/admin/photos/edit/<int:photo_id>')
@login_required
def admin_photos_edit(photo_id):
    db = get_db()
    photo = db.execute('SELECT * FROM photos WHERE id = ?', (photo_id,)).fetchone()
    
    if not photo:
        flash('Photo not found', 'error')
        return redirect(url_for('admin_photos'))
    
    categories = db.execute('SELECT * FROM categories ORDER BY name').fetchall()
    
    return render_template('admin-photos-edit.html', photo=photo, categories=categories)

@app.route('/admin/categories')
@login_required
def admin_categories():
    db = get_db()
    
    categories = db.execute('''
        SELECT c.id, c.name, c.description,
               COUNT(p.id) as photo_count
        FROM categories c
        LEFT JOIN photos p ON c.id = p.category_id
        GROUP BY c.id
        ORDER BY c.name
    ''').fetchall()
    
    return render_template('admin-categories.html', categories=categories)

@app.route('/admin/settings')
@login_required
def admin_settings():
    return render_template('admin-settings.html')

@app.route('/admin/update-settings', methods=['POST'])
@login_required
def admin_update_settings():
    flash('Settings updated successfully', 'success')
    return redirect(url_for('admin_settings'))

@app.route('/admin/update-social', methods=['POST'])
@login_required
def admin_update_social():
    flash('Social links updated successfully', 'success')
    return redirect(url_for('admin_settings'))

@app.route('/admin/security')
@login_required
def admin_security():
    db = get_db()
    
    user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    
    if not user['two_factor_secret']:
        two_factor_secret = pyotp.random_base32()
        db.execute(
            "UPDATE users SET two_factor_secret = ? WHERE id = ?",
            (two_factor_secret, session['user_id'])
        )
        db.commit()
        
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    
    qr_code = None
    if not user['two_factor_enabled']:
        qr_code = generate_qr_code(user['username'], user['two_factor_secret'])
    
    return render_template('admin-security.html',
                          user=user,
                          qr_code=qr_code)

# API Endpoints with enhanced security
@app.route('/api/admin/stats')
@login_required
@rate_limit(max_requests=30, window=60)
def api_admin_stats():
    db = get_db()
    
    total_photos = db.execute('SELECT COUNT(*) as count FROM photos').fetchone()['count']
    total_categories = db.execute('SELECT COUNT(*) as count FROM categories').fetchone()['count']
    total_views = db.execute('SELECT SUM(views) as sum FROM photos').fetchone()['sum'] or 0
    
    storage_used = 0
    for root, dirs, files in os.walk(app.config['UPLOAD_FOLDER']):
        for file in files:
            file_path = os.path.join(root, file)
            if os.path.isfile(file_path):
                storage_used += os.path.getsize(file_path)
    
    return jsonify({
        'total_photos': total_photos,
        'total_categories': total_categories,
        'total_views': total_views,
        'storage_used': storage_used
    })

@app.route('/api/admin/photos/recent')
@login_required
@rate_limit(max_requests=30, window=60)
def api_admin_recent_photos():
    db = get_db()
    
    photos = db.execute('''
        SELECT p.id, p.filename, p.title, c.name as category
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        ORDER BY p.created_at DESC
        LIMIT 6
    ''').fetchall()
    
    results = []
    for photo in photos:
        results.append({
            'id': photo['id'],
            'title': sanitize_input(photo['title']),
            'category': sanitize_input(photo['category'] or 'Uncategorized'),
            'thumbnail_url': url_for('static', filename=f'uploads/thumbnails/{photo["filename"]}')
        })
    
    return jsonify({'photos': results})

@app.route('/api/admin/photos')
@login_required
@rate_limit(max_requests=30, window=60)
def api_admin_photos():
    db = get_db()
    
    # Get and validate query parameters
    page = max(1, request.args.get('page', 1, type=int))
    per_page = min(50, max(1, request.args.get('per_page', 12, type=int)))
    category_id = request.args.get('category', type=int)
    search = sanitize_input(request.args.get('search', ''))
    sort_by = request.args.get('sort_by', 'created_at')
    sort_order = request.args.get('sort_order', 'desc')
    featured_only = request.args.get('featured', '').lower() == 'true'
    
    # Validate sort parameters
    allowed_sort_fields = ['title', 'created_at', 'views', 'category_id']
    allowed_sort_orders = ['asc', 'desc']
    
    if sort_by not in allowed_sort_fields:
        sort_by = 'created_at'
    if sort_order not in allowed_sort_orders:
        sort_order = 'desc'
    
    # Build query with proper parameterization
    query = '''
        SELECT p.id, p.filename, p.title, p.description, p.featured, p.views, p.created_at, 
               c.id as category_id, c.name as category_name
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        WHERE 1=1
    '''
    params = []
    
    # Add filters
    if category_id:
        query += ' AND p.category_id = ?'
        params.append(category_id)
    
    if search:
        query += ' AND (p.title LIKE ? OR p.description LIKE ?)'
        search_term = f'%{search}%'
        params.extend([search_term, search_term])
    
    if featured_only:
        query += ' AND p.featured = 1'
    
    # Add sorting (safe since we validated parameters)
    query += f' ORDER BY p.{sort_by} {sort_order}'
    
    # Add pagination
    query += ' LIMIT ? OFFSET ?'
    offset = (page - 1) * per_page
    params.extend([per_page, offset])
    
    photos = db.execute(query, params).fetchall()
    
    # Get total count for pagination
    count_query = '''
        SELECT COUNT(*) as count
        FROM photos p
        WHERE 1=1
    '''
    count_params = []
    
    if category_id:
        count_query += ' AND p.category_id = ?'
        count_params.append(category_id)
    
    if search:
        count_query += ' AND (p.title LIKE ? OR p.description LIKE ?)'
        search_term = f'%{search}%'
        count_params.extend([search_term, search_term])
    
    if featured_only:
        count_query += ' AND p.featured = 1'
    
    total = db.execute(count_query, count_params).fetchone()['count']
    
    # Format results
    results = []
    for photo in photos:
        results.append({
            'id': photo['id'],
            'title': sanitize_input(photo['title']),
            'description': sanitize_input(photo['description'] or ''),
            'featured': bool(photo['featured']),
            'views': photo['views'],
            'created_at': photo['created_at'],
            'category_id': photo['category_id'],
            'category_name': sanitize_input(photo['category_name'] or 'Uncategorized'),
            'thumbnail_url': url_for('static', filename=f'uploads/thumbnails/{photo["filename"]}'),
            'full_url': url_for('static', filename=f'uploads/{photo["filename"]}')
        })
    
    return jsonify({
        'photos': results,
        'pagination': {
            'page': page,
            'per_page': per_page,
            'total': total,
            'pages': (total + per_page - 1) // per_page
        }
    })

@app.route('/api/admin/photos/<int:photo_id>')
@login_required
@rate_limit(max_requests=30, window=60)
def api_admin_photo(photo_id):
    db = get_db()
    
    photo = db.execute('''
        SELECT p.id, p.filename, p.title, p.description, p.featured, p.views, p.created_at,
               c.id as category_id, c.name as category_name
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        WHERE p.id = ?
    ''', (photo_id,)).fetchone()
    
    if not photo:
        return jsonify({'error': 'Photo not found'}), 404
    
    result = {
        'id': photo['id'],
        'title': sanitize_input(photo['title']),
        'description': sanitize_input(photo['description'] or ''),
        'featured': bool(photo['featured']),
        'views': photo['views'],
        'created_at': photo['created_at'],
        'category_id': photo['category_id'],
        'category_name': sanitize_input(photo['category_name'] or 'Uncategorized'),
        'thumbnail_url': url_for('static', filename=f'uploads/thumbnails/{photo["filename"]}'),
        'full_url': url_for('static', filename=f'uploads/{photo["filename"]}')
    }
    
    return jsonify({'photo': result})

@app.route('/api/admin/photos/<int:photo_id>', methods=['DELETE'])
@login_required
@rate_limit(max_requests=20, window=60)
def api_admin_delete_photo(photo_id):
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    db = get_db()
    
    photo = db.execute('SELECT filename FROM photos WHERE id = ?', (photo_id,)).fetchone()
    
    if not photo:
        return jsonify({'error': 'Photo not found'}), 404
    
    try:
        filename = photo['filename']
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        thumbnail_path = os.path.join(app.config['THUMBNAILS_FOLDER'], filename)
        
        # Secure file deletion
        if os.path.exists(file_path) and os.path.isfile(file_path):
            os.remove(file_path)
        
        if os.path.exists(thumbnail_path) and os.path.isfile(thumbnail_path):
            os.remove(thumbnail_path)
        
        db.execute('DELETE FROM photos WHERE id = ?', (photo_id,))
        db.commit()
        
        return jsonify({'success': True, 'message': 'Photo deleted successfully'})
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error deleting photo: {str(e)}")
        return jsonify({'error': 'Failed to delete photo'}), 500

@app.route('/api/admin/photos/upload', methods=['POST'])
@login_required
@rate_limit(max_requests=10, window=300)
def api_admin_upload_photos():
    token = request.headers.get('X-CSRFToken') or request.form.get('csrf_token')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    if 'photos' not in request.files:
        return jsonify({'error': 'No files were uploaded'}), 400
    
    files = request.files.getlist('photos')
    
    if len(files) == 0 or files[0].filename == '':
        return jsonify({'error': 'No files were selected'}), 400
    
    # Limit number of files
    if len(files) > 20:
        return jsonify({'error': 'Too many files (max 20 at once)'}), 400
    
    # Get and sanitize form data
    category_id = request.form.get('category', '')
    title = sanitize_input(request.form.get('title', ''))
    description = sanitize_input(request.form.get('description', ''))
    featured = 1 if request.form.get('featured') else 0
    
    if category_id == '':
        category_id = None
    
    uploaded_count = 0
    db = get_db()
    
    try:
        for file in files:
            if file and file.filename:
                try:
                    filename = save_uploaded_file(file)
                    
                    db.execute('''
                        INSERT INTO photos (filename, title, description, category_id, featured, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (filename, title, description, category_id, featured, datetime.datetime.now()))
                    
                    uploaded_count += 1
                except ValueError as e:
                    logger.warning(f"File upload failed: {str(e)}")
                    continue
        
        db.commit()
        
        return jsonify({
            'success': True,
            'message': f'Successfully uploaded {uploaded_count} photos',
            'uploaded_count': uploaded_count
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error uploading photos: {str(e)}")
        return jsonify({'error': 'Failed to upload photos'}), 500

@app.route('/api/admin/photos/<int:photo_id>', methods=['PUT'])
@login_required
@rate_limit(max_requests=30, window=60)
def api_admin_update_photo(photo_id):
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    db = get_db()
    
    photo = db.execute('SELECT id FROM photos WHERE id = ?', (photo_id,)).fetchone()
    
    if not photo:
        return jsonify({'error': 'Photo not found'}), 404
    
    data = request.get_json()
    
    title = sanitize_input(data.get('title', ''))
    description = sanitize_input(data.get('description', ''))
    category_id = data.get('category_id')
    featured = data.get('featured', False)
    
    if not title:
        return jsonify({'error': 'Title is required'}), 400
    
    if category_id == '':
        category_id = None
    
    try:
        db.execute('''
            UPDATE photos
            SET title = ?, description = ?, category_id = ?, featured = ?
            WHERE id = ?
        ''', (title, description, category_id, 1 if featured else 0, photo_id))
        
        db.commit()
        
        return jsonify({
            'success': True,
            'message': 'Photo updated successfully'
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error updating photo: {str(e)}")
        return jsonify({'error': 'Failed to update photo'}), 500

@app.route('/api/admin/categories')
@login_required
@rate_limit(max_requests=30, window=60)
def api_admin_categories():
    db = get_db()
    
    categories = db.execute('''
        SELECT c.id, c.name, c.description, 
               COUNT(p.id) as photo_count
        FROM categories c
        LEFT JOIN photos p ON c.id = p.category_id
        GROUP BY c.id
        ORDER BY c.name
    ''').fetchall()
    
    results = []
    for category in categories:
        results.append({
            'id': category['id'],
            'name': sanitize_input(category['name']),
            'description': sanitize_input(category['description'] or ''),
            'photo_count': category['photo_count']
        })
    
    return jsonify({'categories': results})

@app.route('/api/admin/categories', methods=['POST'])
@login_required
@rate_limit(max_requests=20, window=60)
def api_admin_create_category():
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    data = request.get_json()
    
    name = sanitize_input(data.get('name', ''))
    description = sanitize_input(data.get('description', ''))
    
    if not name:
        return jsonify({'error': 'Category name is required'}), 400
    
    if len(name) > 100:
        return jsonify({'error': 'Category name too long (max 100 characters)'}), 400
    
    db = get_db()
    
    existing = db.execute('SELECT id FROM categories WHERE name = ?', (name,)).fetchone()
    
    if existing:
        return jsonify({'error': 'A category with this name already exists'}), 400
    
    try:
        cursor = db.execute('''
            INSERT INTO categories (name, description, created_at)
            VALUES (?, ?, ?)
        ''', (name, description, datetime.datetime.now()))
        
        db.commit()
        
        category_id = cursor.lastrowid
        
        return jsonify({
            'success': True,
            'message': 'Category created successfully',
            'category': {
                'id': category_id,
                'name': name,
                'description': description,
                'photo_count': 0
            }
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error creating category: {str(e)}")
        return jsonify({'error': 'Failed to create category'}), 500

@app.route('/api/admin/categories/<int:category_id>', methods=['PUT'])
@login_required
@rate_limit(max_requests=20, window=60)
def api_admin_update_category(category_id):
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    db = get_db()
    
    category = db.execute('SELECT id FROM categories WHERE id = ?', (category_id,)).fetchone()
    
    if not category:
        return jsonify({'error': 'Category not found'}), 404
    
    data = request.get_json()
    
    name = sanitize_input(data.get('name', ''))
    description = sanitize_input(data.get('description', ''))
    
    if not name:
        return jsonify({'error': 'Category name is required'}), 400
    
    if len(name) > 100:
        return jsonify({'error': 'Category name too long (max 100 characters)'}), 400
    
    existing = db.execute(
        'SELECT id FROM categories WHERE name = ? AND id != ?', 
        (name, category_id)
    ).fetchone()
    
    if existing:
        return jsonify({'error': 'A category with this name already exists'}), 400
    
    try:
        db.execute('''
            UPDATE categories
            SET name = ?, description = ?
            WHERE id = ?
        ''', (name, description, category_id))
        
        db.commit()
        
        return jsonify({
            'success': True,
            'message': 'Category updated successfully'
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error updating category: {str(e)}")
        return jsonify({'error': 'Failed to update category'}), 500

@app.route('/api/admin/categories/<int:category_id>', methods=['DELETE'])
@login_required
@rate_limit(max_requests=20, window=60)
def api_admin_delete_category(category_id):
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    db = get_db()
    
    category = db.execute('SELECT id FROM categories WHERE id = ?', (category_id,)).fetchone()
    
    if not category:
        return jsonify({'error': 'Category not found'}), 404
    
    try:
        # Update photos to have no category
        db.execute('UPDATE photos SET category_id = NULL WHERE category_id = ?', (category_id,))
        
        # Delete the category
        db.execute('DELETE FROM categories WHERE id = ?', (category_id,))
        
        db.commit()
        
        return jsonify({
            'success': True,
            'message': 'Category deleted successfully'
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error deleting category: {str(e)}")
        return jsonify({'error': 'Failed to delete category'}), 500

@app.route('/api/admin/security/change-password', methods=['POST'])
@login_required
@rate_limit(max_requests=5, window=300)
def api_admin_change_password():
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    data = request.get_json()
    
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    confirm_password = data.get('confirm_password', '')
    
    if not current_password or not new_password or not confirm_password:
        return jsonify({'error': 'All fields are required'}), 400
    
    if new_password != confirm_password:
        return jsonify({'error': 'New passwords do not match'}), 400
    
    # Enhanced password validation
    valid, errors = validate_password_security(new_password)
    if not valid:
        return jsonify({'error': '; '.join(errors)}), 400
    
    db = get_db()
    
    user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    
    if not check_password_hash(user['password'], current_password):
        return jsonify({'error': 'Current password is incorrect'}), 401
    
    try:
        hashed_password = generate_password_hash(new_password)
        
        db.execute(
            'UPDATE users SET password = ? WHERE id = ?',
            (hashed_password, session['user_id'])
        )
        
        db.commit()
        
        return jsonify({
            'success': True,
            'message': 'Password changed successfully'
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error changing password: {str(e)}")
        return jsonify({'error': 'Failed to change password'}), 500

@app.route('/api/admin/security/enable-2fa', methods=['POST'])
@login_required
@rate_limit(max_requests=10, window=300)
def api_admin_enable_2fa():
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    data = request.get_json()
    
    verification_code = sanitize_input(data.get('verification_code', ''))
    
    if not verification_code:
        return jsonify({'error': 'Verification code is required'}), 400
    
    # Validate format
    if not re.match(r'^\d{6}from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash, g, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import math
import os
import uuid
import datetime
import sqlite3
import re
import pyotp
import qrcode
from io import BytesIO
import base64
import jwt
from PIL import Image, ExifTags
import logging
import hashlib
import secrets
import time
from collections import defaultdict
import bleach

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler("app.log"), logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__, static_folder='static', static_url_path='/static')

# Configuration
class Config:
    # General settings
    APP_NAME = "Oussama ABIBA Photography Admin"
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    DATABASE = os.path.join(os.path.dirname(__file__), 'photography.db')
    
    # File uploads
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'static/uploads')
    THUMBNAILS_FOLDER = os.path.join(UPLOAD_FOLDER, 'thumbnails')
    ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}
    ALLOWED_MIMES = {'image/jpeg', 'image/png', 'image/webp'}
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024  # 20MB max upload size
    
    # Security settings (Enhanced)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = datetime.timedelta(hours=2)
    JWT_EXPIRATION_DELTA = datetime.timedelta(minutes=30)
    PASSWORD_MIN_LENGTH = 14  # Increased from 12
    
    # Rate limiting
    LOGIN_RATE_LIMIT = 5  # attempts
    LOGIN_BLOCK_DURATION = 900  # 15 minutes in seconds
    API_RATE_LIMIT = 60  # requests per minute
    
    # Create necessary directories
    @classmethod
    def init_folders(cls):
        os.makedirs(cls.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(cls.THUMBNAILS_FOLDER, exist_ok=True)

app.config.from_object(Config)
Config.init_folders()

# Rate limiting storage (use Redis in production)
rate_limit_storage = defaultdict(list)
login_attempts = defaultdict(lambda: {'count': 0, 'last_attempt': 0})

# Security Functions
def rate_limit(max_requests: int = 60, window: int = 60):
    """Rate limiting decorator"""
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

def check_login_attempts(identifier: str) -> bool:
    """Enhanced login attempt checking"""
    now = time.time()
    attempt_data = login_attempts[identifier]
    
    # Reset if block duration has passed
    if now - attempt_data['last_attempt'] > app.config['LOGIN_BLOCK_DURATION']:
        attempt_data['count'] = 0
    
    return attempt_data['count'] < app.config['LOGIN_RATE_LIMIT']

def record_login_attempt(identifier: str, success: bool = False):
    """Record login attempt"""
    now = time.time()
    
    if success:
        login_attempts[identifier] = {'count': 0, 'last_attempt': now}
    else:
        login_attempts[identifier]['count'] += 1
        login_attempts[identifier]['last_attempt'] = now

def validate_password_security(password: str) -> tuple[bool, list[str]]:
    """Enhanced password security validation"""
    errors = []
    
    if len(password) < app.config['PASSWORD_MIN_LENGTH']:
        errors.append(f"Password must be at least {app.config['PASSWORD_MIN_LENGTH']} characters")
    
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain uppercase letters")
    
    if not re.search(r'[a-z]', password):
        errors.append("Password must contain lowercase letters")
    
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain numbers")
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append("Password must contain special characters")
    
    # Check for repeated characters
    if re.search(r'(.)\1{2,}', password):
        errors.append("Password contains too many repeated characters")
    
    # Check against common passwords
    common_passwords = {
        'password123', 'admin123456', 'qwerty123456', 'password1234',
        'administrator', 'letmein123', 'welcome123'
    }
    if password.lower() in common_passwords:
        errors.append("Password is too common")
    
    return len(errors) == 0, errors

def sanitize_input(text: str, allow_html: bool = False) -> str:
    """Sanitize user input"""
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

def secure_file_validator(file) -> tuple[bool, str]:
    """Enhanced file validation"""
    if not file or not file.filename:
        return False, "No file provided"
    
    # Check file size
    file.seek(0, 2)
    size = file.tell()
    file.seek(0)
    
    if size > app.config['MAX_CONTENT_LENGTH']:
        return False, "File too large (max 20MB)"
    
    if size == 0:
        return False, "Empty file not allowed"
    
    # Extension validation
    if not allowed_file(file.filename):
        return False, "Invalid file extension"
    
    # Basic content validation (read first few bytes)
    try:
        header = file.read(100)
        file.seek(0)
        
        # Check for image headers
        jpg_header = header.startswith(b'\xff\xd8\xff')
        png_header = header.startswith(b'\x89PNG\r\n\x1a\n')
        webp_header = b'WEBP' in header[:20]
        
        if not (jpg_header or png_header or webp_header):
            return False, "Invalid image file format"
            
    except Exception:
        return False, "File validation failed"
    
    return True, "Valid"

def basic_malware_check(file_path: str) -> bool:
    """Basic malware detection"""
    try:
        size = os.path.getsize(file_path)
        if size == 0 or size > 50 * 1024 * 1024:
            return False
        
        with open(file_path, 'rb') as f:
            header = f.read(100)
            
            # Check for executable signatures
            pe_signature = b'\x4d\x5a'
            elf_signature = b'\x7f\x45\x4c\x46'
            
            if pe_signature in header or elf_signature in header:
                return False
                
        return True
    except Exception:
        return False

# Security Middleware
@app.before_request
def security_middleware():
    """Security middleware for all requests"""
    # Force HTTPS in production
    if not request.is_secure and not app.debug and request.headers.get('X-Forwarded-Proto') != 'https':
        return redirect(request.url.replace('http://', 'https://'))
    
    # Enhanced CSRF protection
    if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
        # Skip CSRF for login endpoint to avoid chicken-egg problem
        if request.endpoint != 'admin_login':
            token = (
                request.headers.get('X-CSRFToken') or 
                request.form.get('csrf_token') or
                (request.json.get('csrf_token') if request.is_json else None)
            )
            
            if not validate_csrf_token(token):
                if request.is_json:
                    return jsonify({'error': 'CSRF token invalid'}), 403
                else:
                    flash('Security token invalid. Please try again.', 'error')
                    return redirect(request.referrer or url_for('index'))

@app.after_request
def add_security_headers(response):
    """Add security headers to all responses"""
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

# Database connection
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            app.config['DATABASE'],
            detect_types=sqlite3.PARSE_DECLTYPES,
            check_same_thread=False,
            timeout=10.0
        )
        g.db.row_factory = sqlite3.Row
        
        # Enable security features
        g.db.execute('PRAGMA foreign_keys = ON')
        g.db.execute('PRAGMA journal_mode = WAL')
        
    return g.db

def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

app.teardown_appcontext(close_db)

# Initialize database with enhanced security
def init_db():
    with app.app_context():
        db = get_db()
        
        cursor = db.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        tables_exist = cursor.fetchone() is not None
        
        if not tables_exist:
            with app.open_resource('schema.sql') as f:
                db.executescript(f.read().decode('utf8'))
            
            # Generate secure admin password
            default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
            hashed_password = generate_password_hash(default_password)
            
            cursor.execute(
                "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                ('admin', hashed_password, 1, datetime.datetime.now())
            )
            db.commit()
            
            print("\n===== INITIAL ADMIN CREDENTIALS =====")
            print(f"Username: admin")
            print(f"Password: {default_password}")
            print("IMPORTANT: Change this password immediately after first login!")
            print("=====================================\n")
        else:
            cursor.execute("SELECT id FROM users WHERE username = 'admin'")
            user_exists = cursor.fetchone() is not None
            
            if not user_exists:
                default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
                hashed_password = generate_password_hash(default_password)
                
                cursor.execute(
                    "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                    ('admin', hashed_password, 1, datetime.datetime.now())
                )
                db.commit()
                
                print("\n===== INITIAL ADMIN CREDENTIALS =====")
                print(f"Username: admin")
                print(f"Password: {default_password}")
                print("IMPORTANT: Change this password immediately after first login!")
                print("=====================================\n")

# Authentication decorators
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        
        if not user or not user['is_admin']:
            flash('You do not have permission to access this page', 'error')
            return redirect(url_for('admin_login'))
        
        return f(*args, **kwargs)
    return decorated_function

# File handling helpers
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

def save_uploaded_file(file):
    # Validate file first
    valid, message = secure_file_validator(file)
    if not valid:
        raise ValueError(message)
    
    # Generate unique filename
    original_filename = secure_filename(file.filename)
    file_ext = original_filename.rsplit('.', 1)[1].lower()
    unique_filename = f"{uuid.uuid4().hex}.{file_ext}"
    
    # Save file
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
    file.save(file_path)
    
    # Basic malware check
    if not basic_malware_check(file_path):
        os.remove(file_path)
        raise ValueError("File failed security check")
    
    # Create thumbnail
    create_thumbnail(file_path, unique_filename)
    
    return unique_filename

def create_thumbnail(file_path, filename):
    try:
        with Image.open(file_path) as img:
            # Handle EXIF orientation
            try:
                for orientation in ExifTags.TAGS.keys():
                    if ExifTags.TAGS[orientation] == 'Orientation':
                        break
                
                exif = img._getexif()
                if exif is not None and orientation in exif:
                    if exif[orientation] == 2:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT)
                    elif exif[orientation] == 3:
                        img = img.transpose(Image.ROTATE_180)
                    elif exif[orientation] == 4:
                        img = img.transpose(Image.FLIP_TOP_BOTTOM)
                    elif exif[orientation] == 5:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_90)
                    elif exif[orientation] == 6:
                        img = img.transpose(Image.ROTATE_270)
                    elif exif[orientation] == 7:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_270)
                    elif exif[orientation] == 8:
                        img = img.transpose(Image.ROTATE_90)
            except (AttributeError, KeyError, IndexError):
                pass
            
            # Create thumbnail
            img.thumbnail((300, 300))
            thumbnail_path = os.path.join(app.config['THUMBNAILS_FOLDER'], filename)
            img.save(thumbnail_path, quality=85, optimize=True)
    except Exception as e:
        logger.error(f"Error creating thumbnail: {str(e)}")

# Security token functions
def generate_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def validate_csrf_token(form_token):
    if not form_token or form_token != session.get('csrf_token'):
        return False
    return True

def generate_jwt_token(user_id):
    payload = {
        'user_id': user_id,
        'exp': datetime.datetime.utcnow() + app.config['JWT_EXPIRATION_DELTA'],
        'iat': datetime.datetime.utcnow(),
        'jti': str(uuid.uuid4())
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')

def validate_jwt_token(token):
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        db = get_db()
        blacklisted = db.execute("SELECT * FROM jwt_blacklist WHERE jti = ?", (payload.get('jti'),)).fetchone()
        if blacklisted:
            return None
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

# 2FA functions
def generate_qr_code(username, totp_secret):
    totp = pyotp.TOTP(totp_secret)
    uri = totp.provisioning_uri(username, issuer_name=app.config['APP_NAME'])
    
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = BytesIO()
    img.save(buffered)
    return base64.b64encode(buffered.getvalue()).decode('utf-8')

# Helper functions
def format_file_size(bytes):
    if bytes == 0:
        return "0 Bytes"
    
    sizes = ["Bytes", "KB", "MB", "GB", "TB"]
    i = int(math.floor(math.log(bytes, 1024)))
    p = math.pow(1024, i)
    s = round(bytes / p, 2)
    
    return f"{s} {sizes[i]}"

def ensure_directories():
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    uploads_dir = os.path.join(static_dir, 'uploads')
    thumbnails_dir = os.path.join(uploads_dir, 'thumbnails')
    img_dir = os.path.join(static_dir, 'img')
    
    os.makedirs(static_dir, exist_ok=True)
    os.makedirs(uploads_dir, exist_ok=True)
    os.makedirs(thumbnails_dir, exist_ok=True)
    os.makedirs(img_dir, exist_ok=True)
    
    # Create placeholder images if they don't exist
    placeholder_path = os.path.join(img_dir, 'placeholder-1.jpg')
    if not os.path.exists(placeholder_path):
        try:
            from PIL import Image, ImageDraw
            img = Image.new('RGB', (800, 600), color=(20, 20, 20))
            d = ImageDraw.Draw(img)
            img.save(placeholder_path)
            
            for i in range(2, 7):
                img.save(os.path.join(img_dir, f'placeholder-{i}.jpg'))
                
            for i in range(1, 4):
                client_img = Image.new('RGB', (100, 100), color=(30, 30, 30))
                client_img.save(os.path.join(img_dir, f'client-{i}.jpg'))
                
            about_img = Image.new('RGB', (600, 800), color=(30, 30, 30))
            about_img.save(os.path.join(img_dir, 'about.jpg'))
            
        except ImportError:
            logger.warning("Pillow not available, skipping placeholder image creation")

def update_schema_if_needed():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='testimonials'")
        if cursor.fetchone() is None:
            cursor.execute('''
                CREATE TABLE testimonials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    text TEXT NOT NULL,
                    image TEXT,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP
                )
            ''')
            
            default_testimonials = [
                ('Sophia Laurent', 'Marketing Director, Royal Mansour Marrakech', 
                 'Oussama\'s unique perspective transformed our hotel\'s visual identity. His ability to capture the essence of Moroccan hospitality while maintaining a contemporary aesthetic has been invaluable for our marketing efforts.',
                 None, datetime.datetime.now()),
                ('Karim El Fassi', 'Principal Architect, Atlas Design Studio',
                 'Our architectural project in the Atlas Mountains required a photographer who understood both modern design principles and traditional Moroccan aesthetics. Oussama delivered beyond our expectations.',
                 None, datetime.datetime.now()),
                ('Emma Johnson', 'Private Client, London',
                 'The photography for our family\'s visit to Morocco captured the magic of our journey in ways we couldn\'t have imagined. These images will be treasured for generations to come.',
                 None, datetime.datetime.now())
            ]
            
            cursor.executemany(
                "INSERT INTO testimonials (name, title, text, image, created_at) VALUES (?, ?, ?, ?, ?)",
                default_testimonials
            )
            
            db.commit()

# Context processors
@app.context_processor
def inject_data():
    return {
        'current_year': datetime.datetime.now().year
    }

@app.context_processor
def inject_csrf_token():
    def _csrf_token():
        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_hex(32)
        return session['csrf_token']
    return dict(csrf_token=_csrf_token)

# Routes
@app.route('/admin/login', methods=['GET', 'POST'])
@rate_limit(max_requests=10, window=300)  # 10 attempts per 5 minutes
def admin_login():
    if 'user_id' in session:
        return redirect(url_for('admin_dashboard'))
    
    if request.method == 'GET':
        return render_template('admin-login.html')
    
    # Process login
    if request.is_json:
        data = request.get_json()
        username = sanitize_input(data.get('username', ''))
        password = data.get('password', '')
        two_factor_code = sanitize_input(data.get('two_factor_code', ''))
    else:
        username = sanitize_input(request.form.get('username', ''))
        password = request.form.get('password', '')
        two_factor_code = sanitize_input(request.form.get('two_factor_code', ''))
    
    # Validate inputs
    if not username or not password:
        error_msg = 'Username and password are required'
        if request.is_json:
            return jsonify({'error': error_msg}), 400
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check rate limiting
    client_ip = request.remote_addr
    if not check_login_attempts(client_ip) or not check_login_attempts(username):
        error_msg = 'Too many login attempts. Please try again later.'
        if request.is_json:
            return jsonify({'error': error_msg}), 429
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Get user
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    
    # Verify credentials
    if not user or not check_password_hash(user['password'], password):
        record_login_attempt(client_ip, False)
        record_login_attempt(username, False)
        
        error_msg = 'Invalid username or password'
        if request.is_json:
            return jsonify({'error': error_msg}), 401
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check 2FA if enabled
    if user['two_factor_enabled']:
        if not two_factor_code:
            error_msg = '2FA code required'
            if request.is_json:
                return jsonify({'error': error_msg, 'require_2fa': True}), 400
            flash('Please enter your 2FA code', 'error')
            return render_template('admin-login.html', require_2fa=True)
        
        totp = pyotp.TOTP(user['two_factor_secret'])
        if not totp.verify(two_factor_code):
            record_login_attempt(client_ip, False)
            record_login_attempt(username, False)
            
            error_msg = 'Invalid 2FA code'
            if request.is_json:
                return jsonify({'error': error_msg}), 401
            flash(error_msg, 'error')
            return render_template('admin-login.html', require_2fa=True)
    
    # Login successful
    record_login_attempt(client_ip, True)
    record_login_attempt(username, True)
    
    session.clear()
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['is_admin'] = user['is_admin']
    session.permanent = True
    
    # Update last login
    db.execute(
        'UPDATE users SET last_login = ?, last_ip = ? WHERE id = ?',
        (datetime.datetime.now(), client_ip, user['id'])
    )
    db.commit()
    
    generate_csrf_token()
    
    if request.is_json:
        return jsonify({
            'success': True,
            'redirect': url_for('admin_dashboard')
        })
    
    next_page = request.args.get('next')
    if not next_page or not next_page.startswith('/'):
        next_page = url_for('admin_dashboard')
    
    return redirect(next_page)

@app.route('/admin/logout')
def admin_logout():
    token = request.cookies.get('jwt_token')
    if token:
        try:
            payload = validate_jwt_token(token)
            if payload:
                db = get_db()
                db.execute("INSERT INTO jwt_blacklist (jti, blacklisted_at) VALUES (?, ?)",
                          (payload.get('jti'), datetime.datetime.utcnow()))
                db.commit()
        except:
            pass
    
    session.clear()
    flash('You have been logged out successfully', 'success')
    return redirect(url_for('admin_login'))

@app.route('/admin/dashboard')
@login_required
def admin_dashboard():
    db = get_db()
    
    stats = db.execute('''
        SELECT 
            COUNT(*) as total_photos,
            (SELECT COUNT(*) FROM categories) as total_categories,
            SUM(views) as total_views
        FROM photos
    ''').fetchone()
    
    storage_used = 0
    for root, dirs, files in os.walk(app.config['UPLOAD_FOLDER']):
        for file in files:
            file_path = os.path.join(root, file)
            if os.path.isfile(file_path):
                storage_used += os.path.getsize(file_path)
    
    formatted_stats = {
        'total_photos': stats['total_photos'] or 0,
        'total_categories': stats['total_categories'] or 0,
        'total_views': stats['total_views'] or 0,
        'storage_used': format_file_size(storage_used)
    }
    
    recent_photos = db.execute('''
        SELECT p.id, p.filename, p.title, c.name as category_name
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        ORDER BY p.created_at DESC
        LIMIT 6
    ''').fetchall()
    
    categories = db.execute('SELECT * FROM categories ORDER BY name').fetchall()
    
    return render_template('admin-dashboard.html', 
                          stats=formatted_stats,
                          recent_photos=recent_photos,
                          categories=categories)

@app.route('/admin/photos')
@login_required
def admin_photos():
    db = get_db()
    
    page = request.args.get('page', 1, type=int)
    per_page = 12
    
    total = db.execute('SELECT COUNT(*) as count FROM photos').fetchone()['count']
    total_pages = (total + per_page - 1) // per_page
    offset = (page - 1), verification_code):
        return jsonify({'error': 'Invalid verification code format'}), 400
    
    db = get_db()
    
    user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    
    totp = pyotp.TOTP(user['two_factor_secret'])
    if not totp.verify(verification_code):
        return jsonify({'error': 'Invalid verification code'}), 400
    
    try:
        db.execute(
            'UPDATE users SET two_factor_enabled = 1 WHERE id = ?',
            (session['user_id'],)
        )
        
        db.commit()
        
        return jsonify({
            'success': True,
            'message': 'Two-factor authentication enabled successfully'
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error enabling 2FA: {str(e)}")
        return jsonify({'error': 'Failed to enable two-factor authentication'}), 500

@app.route('/api/admin/security/disable-2fa', methods=['POST'])
@login_required
@rate_limit(max_requests=5, window=300)
def api_admin_disable_2fa():
    token = request.headers.get('X-CSRFToken')
    if not validate_csrf_token(token):
        return jsonify({'error': 'Invalid CSRF token'}), 403
    
    data = request.get_json()
    
    password = data.get('password', '')
    
    if not password:
        return jsonify({'error': 'Password is required'}), 400
    
    db = get_db()
    
    user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    
    if not check_password_hash(user['password'], password):
        return jsonify({'error': 'Password is incorrect'}), 401
    
    try:
        db.execute(
            'UPDATE users SET two_factor_enabled = 0 WHERE id = ?',
            (session['user_id'],)
        )
        
        db.commit()
        
        return jsonify({
            'success': True,
            'message': 'Two-factor authentication disabled successfully'
        })
    
    except Exception as e:
        db.rollback()
        logger.error(f"Error disabling 2FA: {str(e)}")
        return jsonify({'error': 'Failed to disable two-factor authentication'}), 500

# Public routes
@app.route('/')
def index():
    db = get_db()
    
    categories = db.execute('''
        SELECT c.id, c.name, c.description,
               (SELECT p.filename FROM photos p
                WHERE p.category_id = c.id AND p.featured = 1
                ORDER BY p.created_at DESC LIMIT 1) as featured_photo_filename
        FROM categories c
        ORDER BY c.name
    ''').fetchall()
    
    formatted_categories = []
    for category in categories:
        formatted_categories.append({
            'id': category['id'],
            'name': sanitize_input(category['name']),
            'description': sanitize_input(category['description']),
            'featured_photo': {
                'filename': category['featured_photo_filename']
            } if category['featured_photo_filename'] else None
        })
    
    testimonials = db.execute('''
        SELECT * FROM testimonials ORDER BY id DESC LIMIT 3
    ''').fetchall()
    
    return render_template('index.html', 
                          categories=formatted_categories,
                          testimonials=testimonials,
                          current_year=datetime.datetime.now().year)

@app.route('/contact', methods=['POST'])
@rate_limit(max_requests=5, window=300)
def contact():
    if request.method == 'POST':
        name = sanitize_input(request.form.get('name', ''))
        email = sanitize_input(request.form.get('email', ''))
        subject = sanitize_input(request.form.get('subject', ''))
        message = sanitize_input(request.form.get('message', ''))
        
        # Validate inputs
        if not name or not email or not message:
            flash('Please fill out all required fields', 'error')
            return redirect(url_for('index') + '#contact')
        
        # Basic email validation
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash, g, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import math
import os
import uuid
import datetime
import sqlite3
import re
import pyotp
import qrcode
from io import BytesIO
import base64
import jwt
from PIL import Image, ExifTags
import logging
import hashlib
import secrets
import time
from collections import defaultdict
import bleach

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler("app.log"), logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__, static_folder='static', static_url_path='/static')

# Configuration
class Config:
    # General settings
    APP_NAME = "Oussama ABIBA Photography Admin"
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    DATABASE = os.path.join(os.path.dirname(__file__), 'photography.db')
    
    # File uploads
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'static/uploads')
    THUMBNAILS_FOLDER = os.path.join(UPLOAD_FOLDER, 'thumbnails')
    ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}
    ALLOWED_MIMES = {'image/jpeg', 'image/png', 'image/webp'}
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024  # 20MB max upload size
    
    # Security settings (Enhanced)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = datetime.timedelta(hours=2)
    JWT_EXPIRATION_DELTA = datetime.timedelta(minutes=30)
    PASSWORD_MIN_LENGTH = 14  # Increased from 12
    
    # Rate limiting
    LOGIN_RATE_LIMIT = 5  # attempts
    LOGIN_BLOCK_DURATION = 900  # 15 minutes in seconds
    API_RATE_LIMIT = 60  # requests per minute
    
    # Create necessary directories
    @classmethod
    def init_folders(cls):
        os.makedirs(cls.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(cls.THUMBNAILS_FOLDER, exist_ok=True)

app.config.from_object(Config)
Config.init_folders()

# Rate limiting storage (use Redis in production)
rate_limit_storage = defaultdict(list)
login_attempts = defaultdict(lambda: {'count': 0, 'last_attempt': 0})

# Security Functions
def rate_limit(max_requests: int = 60, window: int = 60):
    """Rate limiting decorator"""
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

def check_login_attempts(identifier: str) -> bool:
    """Enhanced login attempt checking"""
    now = time.time()
    attempt_data = login_attempts[identifier]
    
    # Reset if block duration has passed
    if now - attempt_data['last_attempt'] > app.config['LOGIN_BLOCK_DURATION']:
        attempt_data['count'] = 0
    
    return attempt_data['count'] < app.config['LOGIN_RATE_LIMIT']

def record_login_attempt(identifier: str, success: bool = False):
    """Record login attempt"""
    now = time.time()
    
    if success:
        login_attempts[identifier] = {'count': 0, 'last_attempt': now}
    else:
        login_attempts[identifier]['count'] += 1
        login_attempts[identifier]['last_attempt'] = now

def validate_password_security(password: str) -> tuple[bool, list[str]]:
    """Enhanced password security validation"""
    errors = []
    
    if len(password) < app.config['PASSWORD_MIN_LENGTH']:
        errors.append(f"Password must be at least {app.config['PASSWORD_MIN_LENGTH']} characters")
    
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain uppercase letters")
    
    if not re.search(r'[a-z]', password):
        errors.append("Password must contain lowercase letters")
    
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain numbers")
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append("Password must contain special characters")
    
    # Check for repeated characters
    if re.search(r'(.)\1{2,}', password):
        errors.append("Password contains too many repeated characters")
    
    # Check against common passwords
    common_passwords = {
        'password123', 'admin123456', 'qwerty123456', 'password1234',
        'administrator', 'letmein123', 'welcome123'
    }
    if password.lower() in common_passwords:
        errors.append("Password is too common")
    
    return len(errors) == 0, errors

def sanitize_input(text: str, allow_html: bool = False) -> str:
    """Sanitize user input"""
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

def secure_file_validator(file) -> tuple[bool, str]:
    """Enhanced file validation"""
    if not file or not file.filename:
        return False, "No file provided"
    
    # Check file size
    file.seek(0, 2)
    size = file.tell()
    file.seek(0)
    
    if size > app.config['MAX_CONTENT_LENGTH']:
        return False, "File too large (max 20MB)"
    
    if size == 0:
        return False, "Empty file not allowed"
    
    # Extension validation
    if not allowed_file(file.filename):
        return False, "Invalid file extension"
    
    # Basic content validation (read first few bytes)
    try:
        header = file.read(100)
        file.seek(0)
        
        # Check for image headers
        jpg_header = header.startswith(b'\xff\xd8\xff')
        png_header = header.startswith(b'\x89PNG\r\n\x1a\n')
        webp_header = b'WEBP' in header[:20]
        
        if not (jpg_header or png_header or webp_header):
            return False, "Invalid image file format"
            
    except Exception:
        return False, "File validation failed"
    
    return True, "Valid"

def basic_malware_check(file_path: str) -> bool:
    """Basic malware detection"""
    try:
        size = os.path.getsize(file_path)
        if size == 0 or size > 50 * 1024 * 1024:
            return False
        
        with open(file_path, 'rb') as f:
            header = f.read(100)
            
            # Check for executable signatures
            pe_signature = b'\x4d\x5a'
            elf_signature = b'\x7f\x45\x4c\x46'
            
            if pe_signature in header or elf_signature in header:
                return False
                
        return True
    except Exception:
        return False

# Security Middleware
@app.before_request
def security_middleware():
    """Security middleware for all requests"""
    # Force HTTPS in production
    if not request.is_secure and not app.debug and request.headers.get('X-Forwarded-Proto') != 'https':
        return redirect(request.url.replace('http://', 'https://'))
    
    # Enhanced CSRF protection
    if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
        # Skip CSRF for login endpoint to avoid chicken-egg problem
        if request.endpoint != 'admin_login':
            token = (
                request.headers.get('X-CSRFToken') or 
                request.form.get('csrf_token') or
                (request.json.get('csrf_token') if request.is_json else None)
            )
            
            if not validate_csrf_token(token):
                if request.is_json:
                    return jsonify({'error': 'CSRF token invalid'}), 403
                else:
                    flash('Security token invalid. Please try again.', 'error')
                    return redirect(request.referrer or url_for('index'))

@app.after_request
def add_security_headers(response):
    """Add security headers to all responses"""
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

# Database connection
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            app.config['DATABASE'],
            detect_types=sqlite3.PARSE_DECLTYPES,
            check_same_thread=False,
            timeout=10.0
        )
        g.db.row_factory = sqlite3.Row
        
        # Enable security features
        g.db.execute('PRAGMA foreign_keys = ON')
        g.db.execute('PRAGMA journal_mode = WAL')
        
    return g.db

def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

app.teardown_appcontext(close_db)

# Initialize database with enhanced security
def init_db():
    with app.app_context():
        db = get_db()
        
        cursor = db.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        tables_exist = cursor.fetchone() is not None
        
        if not tables_exist:
            with app.open_resource('schema.sql') as f:
                db.executescript(f.read().decode('utf8'))
            
            # Generate secure admin password
            default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
            hashed_password = generate_password_hash(default_password)
            
            cursor.execute(
                "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                ('admin', hashed_password, 1, datetime.datetime.now())
            )
            db.commit()
            
            print("\n===== INITIAL ADMIN CREDENTIALS =====")
            print(f"Username: admin")
            print(f"Password: {default_password}")
            print("IMPORTANT: Change this password immediately after first login!")
            print("=====================================\n")
        else:
            cursor.execute("SELECT id FROM users WHERE username = 'admin'")
            user_exists = cursor.fetchone() is not None
            
            if not user_exists:
                default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
                hashed_password = generate_password_hash(default_password)
                
                cursor.execute(
                    "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                    ('admin', hashed_password, 1, datetime.datetime.now())
                )
                db.commit()
                
                print("\n===== INITIAL ADMIN CREDENTIALS =====")
                print(f"Username: admin")
                print(f"Password: {default_password}")
                print("IMPORTANT: Change this password immediately after first login!")
                print("=====================================\n")

# Authentication decorators
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        
        if not user or not user['is_admin']:
            flash('You do not have permission to access this page', 'error')
            return redirect(url_for('admin_login'))
        
        return f(*args, **kwargs)
    return decorated_function

# File handling helpers
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

def save_uploaded_file(file):
    # Validate file first
    valid, message = secure_file_validator(file)
    if not valid:
        raise ValueError(message)
    
    # Generate unique filename
    original_filename = secure_filename(file.filename)
    file_ext = original_filename.rsplit('.', 1)[1].lower()
    unique_filename = f"{uuid.uuid4().hex}.{file_ext}"
    
    # Save file
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
    file.save(file_path)
    
    # Basic malware check
    if not basic_malware_check(file_path):
        os.remove(file_path)
        raise ValueError("File failed security check")
    
    # Create thumbnail
    create_thumbnail(file_path, unique_filename)
    
    return unique_filename

def create_thumbnail(file_path, filename):
    try:
        with Image.open(file_path) as img:
            # Handle EXIF orientation
            try:
                for orientation in ExifTags.TAGS.keys():
                    if ExifTags.TAGS[orientation] == 'Orientation':
                        break
                
                exif = img._getexif()
                if exif is not None and orientation in exif:
                    if exif[orientation] == 2:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT)
                    elif exif[orientation] == 3:
                        img = img.transpose(Image.ROTATE_180)
                    elif exif[orientation] == 4:
                        img = img.transpose(Image.FLIP_TOP_BOTTOM)
                    elif exif[orientation] == 5:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_90)
                    elif exif[orientation] == 6:
                        img = img.transpose(Image.ROTATE_270)
                    elif exif[orientation] == 7:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_270)
                    elif exif[orientation] == 8:
                        img = img.transpose(Image.ROTATE_90)
            except (AttributeError, KeyError, IndexError):
                pass
            
            # Create thumbnail
            img.thumbnail((300, 300))
            thumbnail_path = os.path.join(app.config['THUMBNAILS_FOLDER'], filename)
            img.save(thumbnail_path, quality=85, optimize=True)
    except Exception as e:
        logger.error(f"Error creating thumbnail: {str(e)}")

# Security token functions
def generate_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def validate_csrf_token(form_token):
    if not form_token or form_token != session.get('csrf_token'):
        return False
    return True

def generate_jwt_token(user_id):
    payload = {
        'user_id': user_id,
        'exp': datetime.datetime.utcnow() + app.config['JWT_EXPIRATION_DELTA'],
        'iat': datetime.datetime.utcnow(),
        'jti': str(uuid.uuid4())
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')

def validate_jwt_token(token):
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        db = get_db()
        blacklisted = db.execute("SELECT * FROM jwt_blacklist WHERE jti = ?", (payload.get('jti'),)).fetchone()
        if blacklisted:
            return None
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

# 2FA functions
def generate_qr_code(username, totp_secret):
    totp = pyotp.TOTP(totp_secret)
    uri = totp.provisioning_uri(username, issuer_name=app.config['APP_NAME'])
    
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = BytesIO()
    img.save(buffered)
    return base64.b64encode(buffered.getvalue()).decode('utf-8')

# Helper functions
def format_file_size(bytes):
    if bytes == 0:
        return "0 Bytes"
    
    sizes = ["Bytes", "KB", "MB", "GB", "TB"]
    i = int(math.floor(math.log(bytes, 1024)))
    p = math.pow(1024, i)
    s = round(bytes / p, 2)
    
    return f"{s} {sizes[i]}"

def ensure_directories():
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    uploads_dir = os.path.join(static_dir, 'uploads')
    thumbnails_dir = os.path.join(uploads_dir, 'thumbnails')
    img_dir = os.path.join(static_dir, 'img')
    
    os.makedirs(static_dir, exist_ok=True)
    os.makedirs(uploads_dir, exist_ok=True)
    os.makedirs(thumbnails_dir, exist_ok=True)
    os.makedirs(img_dir, exist_ok=True)
    
    # Create placeholder images if they don't exist
    placeholder_path = os.path.join(img_dir, 'placeholder-1.jpg')
    if not os.path.exists(placeholder_path):
        try:
            from PIL import Image, ImageDraw
            img = Image.new('RGB', (800, 600), color=(20, 20, 20))
            d = ImageDraw.Draw(img)
            img.save(placeholder_path)
            
            for i in range(2, 7):
                img.save(os.path.join(img_dir, f'placeholder-{i}.jpg'))
                
            for i in range(1, 4):
                client_img = Image.new('RGB', (100, 100), color=(30, 30, 30))
                client_img.save(os.path.join(img_dir, f'client-{i}.jpg'))
                
            about_img = Image.new('RGB', (600, 800), color=(30, 30, 30))
            about_img.save(os.path.join(img_dir, 'about.jpg'))
            
        except ImportError:
            logger.warning("Pillow not available, skipping placeholder image creation")

def update_schema_if_needed():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='testimonials'")
        if cursor.fetchone() is None:
            cursor.execute('''
                CREATE TABLE testimonials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    text TEXT NOT NULL,
                    image TEXT,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP
                )
            ''')
            
            default_testimonials = [
                ('Sophia Laurent', 'Marketing Director, Royal Mansour Marrakech', 
                 'Oussama\'s unique perspective transformed our hotel\'s visual identity. His ability to capture the essence of Moroccan hospitality while maintaining a contemporary aesthetic has been invaluable for our marketing efforts.',
                 None, datetime.datetime.now()),
                ('Karim El Fassi', 'Principal Architect, Atlas Design Studio',
                 'Our architectural project in the Atlas Mountains required a photographer who understood both modern design principles and traditional Moroccan aesthetics. Oussama delivered beyond our expectations.',
                 None, datetime.datetime.now()),
                ('Emma Johnson', 'Private Client, London',
                 'The photography for our family\'s visit to Morocco captured the magic of our journey in ways we couldn\'t have imagined. These images will be treasured for generations to come.',
                 None, datetime.datetime.now())
            ]
            
            cursor.executemany(
                "INSERT INTO testimonials (name, title, text, image, created_at) VALUES (?, ?, ?, ?, ?)",
                default_testimonials
            )
            
            db.commit()

# Context processors
@app.context_processor
def inject_data():
    return {
        'current_year': datetime.datetime.now().year
    }

@app.context_processor
def inject_csrf_token():
    def _csrf_token():
        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_hex(32)
        return session['csrf_token']
    return dict(csrf_token=_csrf_token)

# Routes
@app.route('/admin/login', methods=['GET', 'POST'])
@rate_limit(max_requests=10, window=300)  # 10 attempts per 5 minutes
def admin_login():
    if 'user_id' in session:
        return redirect(url_for('admin_dashboard'))
    
    if request.method == 'GET':
        return render_template('admin-login.html')
    
    # Process login
    if request.is_json:
        data = request.get_json()
        username = sanitize_input(data.get('username', ''))
        password = data.get('password', '')
        two_factor_code = sanitize_input(data.get('two_factor_code', ''))
    else:
        username = sanitize_input(request.form.get('username', ''))
        password = request.form.get('password', '')
        two_factor_code = sanitize_input(request.form.get('two_factor_code', ''))
    
    # Validate inputs
    if not username or not password:
        error_msg = 'Username and password are required'
        if request.is_json:
            return jsonify({'error': error_msg}), 400
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check rate limiting
    client_ip = request.remote_addr
    if not check_login_attempts(client_ip) or not check_login_attempts(username):
        error_msg = 'Too many login attempts. Please try again later.'
        if request.is_json:
            return jsonify({'error': error_msg}), 429
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Get user
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    
    # Verify credentials
    if not user or not check_password_hash(user['password'], password):
        record_login_attempt(client_ip, False)
        record_login_attempt(username, False)
        
        error_msg = 'Invalid username or password'
        if request.is_json:
            return jsonify({'error': error_msg}), 401
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check 2FA if enabled
    if user['two_factor_enabled']:
        if not two_factor_code:
            error_msg = '2FA code required'
            if request.is_json:
                return jsonify({'error': error_msg, 'require_2fa': True}), 400
            flash('Please enter your 2FA code', 'error')
            return render_template('admin-login.html', require_2fa=True)
        
        totp = pyotp.TOTP(user['two_factor_secret'])
        if not totp.verify(two_factor_code):
            record_login_attempt(client_ip, False)
            record_login_attempt(username, False)
            
            error_msg = 'Invalid 2FA code'
            if request.is_json:
                return jsonify({'error': error_msg}), 401
            flash(error_msg, 'error')
            return render_template('admin-login.html', require_2fa=True)
    
    # Login successful
    record_login_attempt(client_ip, True)
    record_login_attempt(username, True)
    
    session.clear()
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['is_admin'] = user['is_admin']
    session.permanent = True
    
    # Update last login
    db.execute(
        'UPDATE users SET last_login = ?, last_ip = ? WHERE id = ?',
        (datetime.datetime.now(), client_ip, user['id'])
    )
    db.commit()
    
    generate_csrf_token()
    
    if request.is_json:
        return jsonify({
            'success': True,
            'redirect': url_for('admin_dashboard')
        })
    
    next_page = request.args.get('next')
    if not next_page or not next_page.startswith('/'):
        next_page = url_for('admin_dashboard')
    
    return redirect(next_page)

@app.route('/admin/logout')
def admin_logout():
    token = request.cookies.get('jwt_token')
    if token:
        try:
            payload = validate_jwt_token(token)
            if payload:
                db = get_db()
                db.execute("INSERT INTO jwt_blacklist (jti, blacklisted_at) VALUES (?, ?)",
                          (payload.get('jti'), datetime.datetime.utcnow()))
                db.commit()
        except:
            pass
    
    session.clear()
    flash('You have been logged out successfully', 'success')
    return redirect(url_for('admin_login'))

@app.route('/admin/dashboard')
@login_required
def admin_dashboard():
    db = get_db()
    
    stats = db.execute('''
        SELECT 
            COUNT(*) as total_photos,
            (SELECT COUNT(*) FROM categories) as total_categories,
            SUM(views) as total_views
        FROM photos
    ''').fetchone()
    
    storage_used = 0
    for root, dirs, files in os.walk(app.config['UPLOAD_FOLDER']):
        for file in files:
            file_path = os.path.join(root, file)
            if os.path.isfile(file_path):
                storage_used += os.path.getsize(file_path)
    
    formatted_stats = {
        'total_photos': stats['total_photos'] or 0,
        'total_categories': stats['total_categories'] or 0,
        'total_views': stats['total_views'] or 0,
        'storage_used': format_file_size(storage_used)
    }
    
    recent_photos = db.execute('''
        SELECT p.id, p.filename, p.title, c.name as category_name
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        ORDER BY p.created_at DESC
        LIMIT 6
    ''').fetchall()
    
    categories = db.execute('SELECT * FROM categories ORDER BY name').fetchall()
    
    return render_template('admin-dashboard.html', 
                          stats=formatted_stats,
                          recent_photos=recent_photos,
                          categories=categories)

@app.route('/admin/photos')
@login_required
def admin_photos():
    db = get_db()
    
    page = request.args.get('page', 1, type=int)
    per_page = 12
    
    total = db.execute('SELECT COUNT(*) as count FROM photos').fetchone()['count']
    total_pages = (total + per_page - 1) // per_page
    offset = (page - 1)
        if not re.match(email_pattern, email):
            flash('Please enter a valid email address', 'error')
            return redirect(url_for('index') + '#contact')
        
        # Log contact form submission
        logger.info(f"Contact form submission from {name} ({email}): {subject}")
        
        flash('Your message has been sent. We will get back to you soon!', 'success')
        return redirect(url_for('index') + '#contact')

# Initialize application
ensure_directories()

with app.app_context():
    update_schema_if_needed()
    init_db()

# Error handlers
@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('500.html'), 500

@app.errorhandler(429)
def rate_limit_exceeded(e):
    return jsonify({'error': 'Rate limit exceeded. Please try again later.'}), 429

@app.errorhandler(413)
def file_too_large(e):
    return jsonify({'error': 'File too large. Maximum size is 20MB.'}), 413

if __name__ == '__main__':
    from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash, g, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import math
import os
import uuid
import datetime
import sqlite3
import re
import pyotp
import qrcode
from io import BytesIO
import base64
import jwt
from PIL import Image, ExifTags
import logging
import hashlib
import secrets
import time
from collections import defaultdict
import bleach

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler("app.log"), logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__, static_folder='static', static_url_path='/static')

# Configuration
class Config:
    # General settings
    APP_NAME = "Oussama ABIBA Photography Admin"
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    DATABASE = os.path.join(os.path.dirname(__file__), 'photography.db')
    
    # File uploads
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'static/uploads')
    THUMBNAILS_FOLDER = os.path.join(UPLOAD_FOLDER, 'thumbnails')
    ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}
    ALLOWED_MIMES = {'image/jpeg', 'image/png', 'image/webp'}
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024  # 20MB max upload size
    
    # Security settings (Enhanced)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = datetime.timedelta(hours=2)
    JWT_EXPIRATION_DELTA = datetime.timedelta(minutes=30)
    PASSWORD_MIN_LENGTH = 14  # Increased from 12
    
    # Rate limiting
    LOGIN_RATE_LIMIT = 5  # attempts
    LOGIN_BLOCK_DURATION = 900  # 15 minutes in seconds
    API_RATE_LIMIT = 60  # requests per minute
    
    # Create necessary directories
    @classmethod
    def init_folders(cls):
        os.makedirs(cls.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(cls.THUMBNAILS_FOLDER, exist_ok=True)

app.config.from_object(Config)
Config.init_folders()

# Rate limiting storage (use Redis in production)
rate_limit_storage = defaultdict(list)
login_attempts = defaultdict(lambda: {'count': 0, 'last_attempt': 0})

# Security Functions
def rate_limit(max_requests: int = 60, window: int = 60):
    """Rate limiting decorator"""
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

def check_login_attempts(identifier: str) -> bool:
    """Enhanced login attempt checking"""
    now = time.time()
    attempt_data = login_attempts[identifier]
    
    # Reset if block duration has passed
    if now - attempt_data['last_attempt'] > app.config['LOGIN_BLOCK_DURATION']:
        attempt_data['count'] = 0
    
    return attempt_data['count'] < app.config['LOGIN_RATE_LIMIT']

def record_login_attempt(identifier: str, success: bool = False):
    """Record login attempt"""
    now = time.time()
    
    if success:
        login_attempts[identifier] = {'count': 0, 'last_attempt': now}
    else:
        login_attempts[identifier]['count'] += 1
        login_attempts[identifier]['last_attempt'] = now

def validate_password_security(password: str) -> tuple[bool, list[str]]:
    """Enhanced password security validation"""
    errors = []
    
    if len(password) < app.config['PASSWORD_MIN_LENGTH']:
        errors.append(f"Password must be at least {app.config['PASSWORD_MIN_LENGTH']} characters")
    
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain uppercase letters")
    
    if not re.search(r'[a-z]', password):
        errors.append("Password must contain lowercase letters")
    
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain numbers")
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append("Password must contain special characters")
    
    # Check for repeated characters
    if re.search(r'(.)\1{2,}', password):
        errors.append("Password contains too many repeated characters")
    
    # Check against common passwords
    common_passwords = {
        'password123', 'admin123456', 'qwerty123456', 'password1234',
        'administrator', 'letmein123', 'welcome123'
    }
    if password.lower() in common_passwords:
        errors.append("Password is too common")
    
    return len(errors) == 0, errors

def sanitize_input(text: str, allow_html: bool = False) -> str:
    """Sanitize user input"""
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

def secure_file_validator(file) -> tuple[bool, str]:
    """Enhanced file validation"""
    if not file or not file.filename:
        return False, "No file provided"
    
    # Check file size
    file.seek(0, 2)
    size = file.tell()
    file.seek(0)
    
    if size > app.config['MAX_CONTENT_LENGTH']:
        return False, "File too large (max 20MB)"
    
    if size == 0:
        return False, "Empty file not allowed"
    
    # Extension validation
    if not allowed_file(file.filename):
        return False, "Invalid file extension"
    
    # Basic content validation (read first few bytes)
    try:
        header = file.read(100)
        file.seek(0)
        
        # Check for image headers
        jpg_header = header.startswith(b'\xff\xd8\xff')
        png_header = header.startswith(b'\x89PNG\r\n\x1a\n')
        webp_header = b'WEBP' in header[:20]
        
        if not (jpg_header or png_header or webp_header):
            return False, "Invalid image file format"
            
    except Exception:
        return False, "File validation failed"
    
    return True, "Valid"

def basic_malware_check(file_path: str) -> bool:
    """Basic malware detection"""
    try:
        size = os.path.getsize(file_path)
        if size == 0 or size > 50 * 1024 * 1024:
            return False
        
        with open(file_path, 'rb') as f:
            header = f.read(100)
            
            # Check for executable signatures
            pe_signature = b'\x4d\x5a'
            elf_signature = b'\x7f\x45\x4c\x46'
            
            if pe_signature in header or elf_signature in header:
                return False
                
        return True
    except Exception:
        return False

# Security Middleware
@app.before_request
def security_middleware():
    """Security middleware for all requests"""
    # Force HTTPS in production
    if not request.is_secure and not app.debug and request.headers.get('X-Forwarded-Proto') != 'https':
        return redirect(request.url.replace('http://', 'https://'))
    
    # Enhanced CSRF protection
    if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
        # Skip CSRF for login endpoint to avoid chicken-egg problem
        if request.endpoint != 'admin_login':
            token = (
                request.headers.get('X-CSRFToken') or 
                request.form.get('csrf_token') or
                (request.json.get('csrf_token') if request.is_json else None)
            )
            
            if not validate_csrf_token(token):
                if request.is_json:
                    return jsonify({'error': 'CSRF token invalid'}), 403
                else:
                    flash('Security token invalid. Please try again.', 'error')
                    return redirect(request.referrer or url_for('index'))

@app.after_request
def add_security_headers(response):
    """Add security headers to all responses"""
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

# Database connection
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            app.config['DATABASE'],
            detect_types=sqlite3.PARSE_DECLTYPES,
            check_same_thread=False,
            timeout=10.0
        )
        g.db.row_factory = sqlite3.Row
        
        # Enable security features
        g.db.execute('PRAGMA foreign_keys = ON')
        g.db.execute('PRAGMA journal_mode = WAL')
        
    return g.db

def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

app.teardown_appcontext(close_db)

# Initialize database with enhanced security
def init_db():
    with app.app_context():
        db = get_db()
        
        cursor = db.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        tables_exist = cursor.fetchone() is not None
        
        if not tables_exist:
            with app.open_resource('schema.sql') as f:
                db.executescript(f.read().decode('utf8'))
            
            # Generate secure admin password
            default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
            hashed_password = generate_password_hash(default_password)
            
            cursor.execute(
                "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                ('admin', hashed_password, 1, datetime.datetime.now())
            )
            db.commit()
            
            print("\n===== INITIAL ADMIN CREDENTIALS =====")
            print(f"Username: admin")
            print(f"Password: {default_password}")
            print("IMPORTANT: Change this password immediately after first login!")
            print("=====================================\n")
        else:
            cursor.execute("SELECT id FROM users WHERE username = 'admin'")
            user_exists = cursor.fetchone() is not None
            
            if not user_exists:
                default_password = secrets.token_urlsafe(16) + '!' + secrets.token_urlsafe(4).upper()
                hashed_password = generate_password_hash(default_password)
                
                cursor.execute(
                    "INSERT INTO users (username, password, is_admin, created_at) VALUES (?, ?, ?, ?)",
                    ('admin', hashed_password, 1, datetime.datetime.now())
                )
                db.commit()
                
                print("\n===== INITIAL ADMIN CREDENTIALS =====")
                print(f"Username: admin")
                print(f"Password: {default_password}")
                print("IMPORTANT: Change this password immediately after first login!")
                print("=====================================\n")

# Authentication decorators
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('admin_login', next=request.url))
        
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        
        if not user or not user['is_admin']:
            flash('You do not have permission to access this page', 'error')
            return redirect(url_for('admin_login'))
        
        return f(*args, **kwargs)
    return decorated_function

# File handling helpers
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

def save_uploaded_file(file):
    # Validate file first
    valid, message = secure_file_validator(file)
    if not valid:
        raise ValueError(message)
    
    # Generate unique filename
    original_filename = secure_filename(file.filename)
    file_ext = original_filename.rsplit('.', 1)[1].lower()
    unique_filename = f"{uuid.uuid4().hex}.{file_ext}"
    
    # Save file
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
    file.save(file_path)
    
    # Basic malware check
    if not basic_malware_check(file_path):
        os.remove(file_path)
        raise ValueError("File failed security check")
    
    # Create thumbnail
    create_thumbnail(file_path, unique_filename)
    
    return unique_filename

def create_thumbnail(file_path, filename):
    try:
        with Image.open(file_path) as img:
            # Handle EXIF orientation
            try:
                for orientation in ExifTags.TAGS.keys():
                    if ExifTags.TAGS[orientation] == 'Orientation':
                        break
                
                exif = img._getexif()
                if exif is not None and orientation in exif:
                    if exif[orientation] == 2:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT)
                    elif exif[orientation] == 3:
                        img = img.transpose(Image.ROTATE_180)
                    elif exif[orientation] == 4:
                        img = img.transpose(Image.FLIP_TOP_BOTTOM)
                    elif exif[orientation] == 5:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_90)
                    elif exif[orientation] == 6:
                        img = img.transpose(Image.ROTATE_270)
                    elif exif[orientation] == 7:
                        img = img.transpose(Image.FLIP_LEFT_RIGHT).transpose(Image.ROTATE_270)
                    elif exif[orientation] == 8:
                        img = img.transpose(Image.ROTATE_90)
            except (AttributeError, KeyError, IndexError):
                pass
            
            # Create thumbnail
            img.thumbnail((300, 300))
            thumbnail_path = os.path.join(app.config['THUMBNAILS_FOLDER'], filename)
            img.save(thumbnail_path, quality=85, optimize=True)
    except Exception as e:
        logger.error(f"Error creating thumbnail: {str(e)}")

# Security token functions
def generate_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def validate_csrf_token(form_token):
    if not form_token or form_token != session.get('csrf_token'):
        return False
    return True

def generate_jwt_token(user_id):
    payload = {
        'user_id': user_id,
        'exp': datetime.datetime.utcnow() + app.config['JWT_EXPIRATION_DELTA'],
        'iat': datetime.datetime.utcnow(),
        'jti': str(uuid.uuid4())
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')

def validate_jwt_token(token):
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        db = get_db()
        blacklisted = db.execute("SELECT * FROM jwt_blacklist WHERE jti = ?", (payload.get('jti'),)).fetchone()
        if blacklisted:
            return None
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

# 2FA functions
def generate_qr_code(username, totp_secret):
    totp = pyotp.TOTP(totp_secret)
    uri = totp.provisioning_uri(username, issuer_name=app.config['APP_NAME'])
    
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = BytesIO()
    img.save(buffered)
    return base64.b64encode(buffered.getvalue()).decode('utf-8')

# Helper functions
def format_file_size(bytes):
    if bytes == 0:
        return "0 Bytes"
    
    sizes = ["Bytes", "KB", "MB", "GB", "TB"]
    i = int(math.floor(math.log(bytes, 1024)))
    p = math.pow(1024, i)
    s = round(bytes / p, 2)
    
    return f"{s} {sizes[i]}"

def ensure_directories():
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    uploads_dir = os.path.join(static_dir, 'uploads')
    thumbnails_dir = os.path.join(uploads_dir, 'thumbnails')
    img_dir = os.path.join(static_dir, 'img')
    
    os.makedirs(static_dir, exist_ok=True)
    os.makedirs(uploads_dir, exist_ok=True)
    os.makedirs(thumbnails_dir, exist_ok=True)
    os.makedirs(img_dir, exist_ok=True)
    
    # Create placeholder images if they don't exist
    placeholder_path = os.path.join(img_dir, 'placeholder-1.jpg')
    if not os.path.exists(placeholder_path):
        try:
            from PIL import Image, ImageDraw
            img = Image.new('RGB', (800, 600), color=(20, 20, 20))
            d = ImageDraw.Draw(img)
            img.save(placeholder_path)
            
            for i in range(2, 7):
                img.save(os.path.join(img_dir, f'placeholder-{i}.jpg'))
                
            for i in range(1, 4):
                client_img = Image.new('RGB', (100, 100), color=(30, 30, 30))
                client_img.save(os.path.join(img_dir, f'client-{i}.jpg'))
                
            about_img = Image.new('RGB', (600, 800), color=(30, 30, 30))
            about_img.save(os.path.join(img_dir, 'about.jpg'))
            
        except ImportError:
            logger.warning("Pillow not available, skipping placeholder image creation")

def update_schema_if_needed():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='testimonials'")
        if cursor.fetchone() is None:
            cursor.execute('''
                CREATE TABLE testimonials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    text TEXT NOT NULL,
                    image TEXT,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP
                )
            ''')
            
            default_testimonials = [
                ('Sophia Laurent', 'Marketing Director, Royal Mansour Marrakech', 
                 'Oussama\'s unique perspective transformed our hotel\'s visual identity. His ability to capture the essence of Moroccan hospitality while maintaining a contemporary aesthetic has been invaluable for our marketing efforts.',
                 None, datetime.datetime.now()),
                ('Karim El Fassi', 'Principal Architect, Atlas Design Studio',
                 'Our architectural project in the Atlas Mountains required a photographer who understood both modern design principles and traditional Moroccan aesthetics. Oussama delivered beyond our expectations.',
                 None, datetime.datetime.now()),
                ('Emma Johnson', 'Private Client, London',
                 'The photography for our family\'s visit to Morocco captured the magic of our journey in ways we couldn\'t have imagined. These images will be treasured for generations to come.',
                 None, datetime.datetime.now())
            ]
            
            cursor.executemany(
                "INSERT INTO testimonials (name, title, text, image, created_at) VALUES (?, ?, ?, ?, ?)",
                default_testimonials
            )
            
            db.commit()

# Context processors
@app.context_processor
def inject_data():
    return {
        'current_year': datetime.datetime.now().year
    }

@app.context_processor
def inject_csrf_token():
    def _csrf_token():
        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_hex(32)
        return session['csrf_token']
    return dict(csrf_token=_csrf_token)

# Routes
@app.route('/admin/login', methods=['GET', 'POST'])
@rate_limit(max_requests=10, window=300)  # 10 attempts per 5 minutes
def admin_login():
    if 'user_id' in session:
        return redirect(url_for('admin_dashboard'))
    
    if request.method == 'GET':
        return render_template('admin-login.html')
    
    # Process login
    if request.is_json:
        data = request.get_json()
        username = sanitize_input(data.get('username', ''))
        password = data.get('password', '')
        two_factor_code = sanitize_input(data.get('two_factor_code', ''))
    else:
        username = sanitize_input(request.form.get('username', ''))
        password = request.form.get('password', '')
        two_factor_code = sanitize_input(request.form.get('two_factor_code', ''))
    
    # Validate inputs
    if not username or not password:
        error_msg = 'Username and password are required'
        if request.is_json:
            return jsonify({'error': error_msg}), 400
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check rate limiting
    client_ip = request.remote_addr
    if not check_login_attempts(client_ip) or not check_login_attempts(username):
        error_msg = 'Too many login attempts. Please try again later.'
        if request.is_json:
            return jsonify({'error': error_msg}), 429
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Get user
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    
    # Verify credentials
    if not user or not check_password_hash(user['password'], password):
        record_login_attempt(client_ip, False)
        record_login_attempt(username, False)
        
        error_msg = 'Invalid username or password'
        if request.is_json:
            return jsonify({'error': error_msg}), 401
        flash(error_msg, 'error')
        return render_template('admin-login.html')
    
    # Check 2FA if enabled
    if user['two_factor_enabled']:
        if not two_factor_code:
            error_msg = '2FA code required'
            if request.is_json:
                return jsonify({'error': error_msg, 'require_2fa': True}), 400
            flash('Please enter your 2FA code', 'error')
            return render_template('admin-login.html', require_2fa=True)
        
        totp = pyotp.TOTP(user['two_factor_secret'])
        if not totp.verify(two_factor_code):
            record_login_attempt(client_ip, False)
            record_login_attempt(username, False)
            
            error_msg = 'Invalid 2FA code'
            if request.is_json:
                return jsonify({'error': error_msg}), 401
            flash(error_msg, 'error')
            return render_template('admin-login.html', require_2fa=True)
    
    # Login successful
    record_login_attempt(client_ip, True)
    record_login_attempt(username, True)
    
    session.clear()
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['is_admin'] = user['is_admin']
    session.permanent = True
    
    # Update last login
    db.execute(
        'UPDATE users SET last_login = ?, last_ip = ? WHERE id = ?',
        (datetime.datetime.now(), client_ip, user['id'])
    )
    db.commit()
    
    generate_csrf_token()
    
    if request.is_json:
        return jsonify({
            'success': True,
            'redirect': url_for('admin_dashboard')
        })
    
    next_page = request.args.get('next')
    if not next_page or not next_page.startswith('/'):
        next_page = url_for('admin_dashboard')
    
    return redirect(next_page)

@app.route('/admin/logout')
def admin_logout():
    token = request.cookies.get('jwt_token')
    if token:
        try:
            payload = validate_jwt_token(token)
            if payload:
                db = get_db()
                db.execute("INSERT INTO jwt_blacklist (jti, blacklisted_at) VALUES (?, ?)",
                          (payload.get('jti'), datetime.datetime.utcnow()))
                db.commit()
        except:
            pass
    
    session.clear()
    flash('You have been logged out successfully', 'success')
    return redirect(url_for('admin_login'))

@app.route('/admin/dashboard')
@login_required
def admin_dashboard():
    db = get_db()
    
    stats = db.execute('''
        SELECT 
            COUNT(*) as total_photos,
            (SELECT COUNT(*) FROM categories) as total_categories,
            SUM(views) as total_views
        FROM photos
    ''').fetchone()
    
    storage_used = 0
    for root, dirs, files in os.walk(app.config['UPLOAD_FOLDER']):
        for file in files:
            file_path = os.path.join(root, file)
            if os.path.isfile(file_path):
                storage_used += os.path.getsize(file_path)
    
    formatted_stats = {
        'total_photos': stats['total_photos'] or 0,
        'total_categories': stats['total_categories'] or 0,
        'total_views': stats['total_views'] or 0,
        'storage_used': format_file_size(storage_used)
    }
    
    recent_photos = db.execute('''
        SELECT p.id, p.filename, p.title, c.name as category_name
        FROM photos p
        LEFT JOIN categories c ON p.category_id = c.id
        ORDER BY p.created_at DESC
        LIMIT 6
    ''').fetchall()
    
    categories = db.execute('SELECT * FROM categories ORDER BY name').fetchall()
    
    return render_template('admin-dashboard.html', 
                          stats=formatted_stats,
                          recent_photos=recent_photos,
                          categories=categories)

@app.route('/admin/photos')
@login_required
def admin_photos():
    db = get_db()
    
    page = request.args.get('page', 1, type=int)
    per_page = 12
    
    total = db.execute('SELECT COUNT(*) as count FROM photos').fetchone()['count']
    total_pages = (total + per_page - 1) // per_page
    offset = (page - 1)