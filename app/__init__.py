"""Application factory pattern."""
import logging
import os
from flask import Flask
from flask_session import Session

from app.config import config_dict
from app.extensions import db, login_manager
from app.errors import register_error_handlers
from app.security import register_security_middleware


def create_app(config_name='production'):
    """Create Flask application."""
    app = Flask(__name__, 
           template_folder='../templates',
           static_folder='../static')
    
    # Load configuration
    app.config.from_object(config_dict[config_name])
    
    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    Session(app)
    
    # Register security middleware
    register_security_middleware(app)
    
    # Register blueprints
    from app.main import bp as main_bp
    app.register_blueprint(main_bp)
    
    from app.auth import bp as auth_bp
    app.register_blueprint(auth_bp, url_prefix='/auth')
    
    from app.admin import bp as admin_bp
    app.register_blueprint(admin_bp, url_prefix='/admin')
    
    # Register error handlers
    register_error_handlers(app)
    
    # Configure logging
    if not app.debug and not app.testing:
        configure_logging(app)
    
    return app


def configure_logging(app):
    """Configure application logging."""
    if not os.path.exists('logs'):
        os.mkdir('logs')
        
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler("logs/app.log"),
            logging.StreamHandler()
        ]
    )