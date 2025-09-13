"""Custom decorators."""
from functools import wraps
from flask import redirect, url_for, flash, jsonify, request
from flask_login import current_user


def admin_required(f):
    """Require admin privileges."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            if request.is_json:
                return jsonify({'error': 'Authentication required'}), 401
            return redirect(url_for('auth.login'))
        
        if not current_user.is_admin:
            if request.is_json:
                return jsonify({'error': 'Admin privileges required'}), 403
            flash('You do not have permission to access this page', 'error')
            return redirect(url_for('main.index'))
        
        return f(*args, **kwargs)
    return decorated_function


def api_key_required(f):
    """Require API key for API endpoints."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        if not api_key:
            return jsonify({'error': 'API key required'}), 401
        
        # Add API key validation logic here
        # For now, we'll skip this as it's not implemented in the original
        
        return f(*args, **kwargs)
    return decorated_function


def rate_limit_decorator(max_requests=60, window=60):
    """Rate limiting decorator."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # Import here to avoid circular imports
            from app.security import rate_limit
            return rate_limit(max_requests, window)(f)(*args, **kwargs)
        return decorated_function
    return decorator


def csrf_required(f):
    """Require CSRF token for non-GET requests."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
            from app.security import validate_csrf_token
            
            token = (
                request.headers.get('X-CSRFToken') or 
                request.form.get('csrf_token') or
                (request.json.get('csrf_token') if request.is_json else None)
            )
            
            if not validate_csrf_token(token):
                if request.is_json:
                    return jsonify({'error': 'CSRF token invalid'}), 403
                flash('Security token invalid. Please try again.', 'error')
                return redirect(request.referrer or url_for('main.index'))
        
        return f(*args, **kwargs)
    return decorated_function