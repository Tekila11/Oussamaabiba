"""Authentication routes."""
from datetime import datetime
from flask import render_template, request, redirect, url_for, flash, jsonify, session
from flask_login import login_user, logout_user, current_user, login_required
from app.auth import bp
from app.models import User
from app.extensions import db
from app.security import (
    sanitize_input, 
    check_login_attempts, 
    record_login_attempt,
    rate_limit
)


@bp.route('/login', methods=['GET', 'POST'])
@rate_limit(max_requests=10, window=300)  # 10 attempts per 5 minutes
def login():
    """User login."""
    if current_user.is_authenticated:
        return redirect(url_for('admin.dashboard'))
    
    if request.method == 'POST':
        # Check if IP is blocked
        client_ip = request.remote_addr
        if check_login_attempts(client_ip):
            if request.is_json:
                return jsonify({'error': 'Too many login attempts. Please try again later.'}), 429
            flash('Too many login attempts. Please try again later.', 'error')
            return render_template('admin-login.html')
        
        # Get form data
        if request.is_json:
            data = request.get_json()
            username = sanitize_input(data.get('username', ''))
            password = data.get('password', '')
            two_factor_code = sanitize_input(data.get('two_factor_code', ''))
        else:
            username = sanitize_input(request.form.get('username', ''))
            password = request.form.get('password', '')
            two_factor_code = sanitize_input(request.form.get('two_factor_code', ''))
        
        # Validate input
        if not username or not password:
            record_login_attempt(client_ip, success=False)
            if request.is_json:
                return jsonify({'error': 'Username and password are required'}), 400
            flash('Username and password are required', 'error')
            return render_template('admin-login.html')
        
        # Find user
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            # Check 2FA if enabled
            if user.two_factor_enabled:
                if not two_factor_code:
                    if request.is_json:
                        return jsonify({'error': '2FA code required'}), 400
                    flash('Two-factor authentication code required', 'error')
                    return render_template('admin-login.html')
                
                # Validate 2FA code
                if not validate_2fa_code(user, two_factor_code):
                    record_login_attempt(client_ip, success=False)
                    if request.is_json:
                        return jsonify({'error': 'Invalid 2FA code'}), 400
                    flash('Invalid two-factor authentication code', 'error')
                    return render_template('admin-login.html')
            
            # Successful login
            login_user(user, remember=True)
            user.last_login = datetime.utcnow()
            user.last_ip = client_ip
            db.session.commit()
            
            record_login_attempt(client_ip, success=True)
            
            if request.is_json:
                return jsonify({'message': 'Login successful'}), 200
            
            next_page = request.args.get('next')
            if not next_page or not next_page.startswith('/'):
                next_page = url_for('admin.dashboard')
            
            return redirect(next_page)
        else:
            # Failed login
            record_login_attempt(client_ip, success=False)
            if request.is_json:
                return jsonify({'error': 'Invalid username or password'}), 401
            flash('Invalid username or password', 'error')
    
    return render_template('admin-login.html')


@bp.route('/logout')
def logout():
    """User logout."""
    logout_user()
    flash('You have been logged out', 'info')
    return redirect(url_for('main.index'))


@bp.route('/change-password', methods=['POST'])
@login_required
def change_password():
    """Change user password."""
    if not current_user.is_authenticated:
        return jsonify({'error': 'Authentication required'}), 401
    
    data = request.get_json()
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    confirm_password = data.get('confirm_password', '')
    
    # Validate input
    if not all([current_password, new_password, confirm_password]):
        return jsonify({'error': 'All fields are required'}), 400
    
    if new_password != confirm_password:
        return jsonify({'error': 'New passwords do not match'}), 400
    
    if len(new_password) < 12:
        return jsonify({'error': 'Password must be at least 12 characters long'}), 400
    
    # Check current password
    if not current_user.check_password(current_password):
        return jsonify({'error': 'Current password is incorrect'}), 400
    
    # Update password
    current_user.set_password(new_password)
    db.session.commit()
    
    return jsonify({'message': 'Password changed successfully'}), 200


@bp.route('/setup-2fa', methods=['POST'])
@login_required
def setup_2fa():
    """Setup two-factor authentication."""
    if not current_user.is_authenticated:
        return jsonify({'error': 'Authentication required'}), 401
    
    import pyotp
    import qrcode
    import io
    import base64
    
    # Generate secret
    secret = pyotp.random_base32()
    current_user.two_factor_secret = secret
    db.session.commit()
    
    # Generate QR code
    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=current_user.username,
        issuer_name="Oussama ABIBA Photography"
    )
    
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(totp_uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Convert to base64
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    img_str = base64.b64encode(buffered.getvalue()).decode()
    
    return jsonify({
        'secret': secret,
        'qr_code': img_str
    }), 200


@bp.route('/enable-2fa', methods=['POST'])
@login_required
def enable_2fa():
    """Enable two-factor authentication."""
    if not current_user.is_authenticated:
        return jsonify({'error': 'Authentication required'}), 401
    
    data = request.get_json()
    verification_code = sanitize_input(data.get('verification_code', ''))
    
    if not verification_code:
        return jsonify({'error': 'Verification code is required'}), 400
    
    # Validate 2FA code
    if validate_2fa_code(current_user, verification_code):
        current_user.two_factor_enabled = True
        db.session.commit()
        return jsonify({'message': '2FA enabled successfully'}), 200
    else:
        return jsonify({'error': 'Invalid verification code'}), 400


@bp.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    """Disable two-factor authentication."""
    if not current_user.is_authenticated:
        return jsonify({'error': 'Authentication required'}), 401
    
    data = request.get_json()
    password = data.get('password', '')
    
    if not password:
        return jsonify({'error': 'Password is required'}), 400
    
    if not current_user.check_password(password):
        return jsonify({'error': 'Incorrect password'}), 400
    
    current_user.two_factor_enabled = False
    current_user.two_factor_secret = None
    db.session.commit()
    
    return jsonify({'message': '2FA disabled successfully'}), 200


def validate_2fa_code(user, code):
    """Validate 2FA code."""
    if not user.two_factor_secret:
        return False
    
    try:
        import pyotp
        totp = pyotp.TOTP(user.two_factor_secret)
        return totp.verify(code, valid_window=1)  # Allow 1 step tolerance
    except Exception:
        return False