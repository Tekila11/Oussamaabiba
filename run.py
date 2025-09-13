#!/usr/bin/env python3
"""Application entry point."""
import os
import sys
from app import create_app, db
from app.utils import ensure_directories, update_schema_if_needed

# Create app instance
app = create_app(os.getenv('FLASK_ENV', 'production'))

if __name__ == '__main__':
    with app.app_context():
        ensure_directories()
        update_schema_if_needed()
        db.create_all()
    
    # Development server
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=app.config['DEBUG']
    )