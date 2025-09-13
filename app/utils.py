"""Utility functions."""
import os
import sqlite3
from PIL import Image
from flask import current_app, url_for


def ensure_directories():
    """Ensure required directories exist."""
    directories = [
        current_app.config['UPLOAD_FOLDER'],
        current_app.config['THUMBNAILS_FOLDER'],
        'logs',
        'instance'
    ]
    
    for directory in directories:
        if not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)


def update_schema_if_needed():
    """Update database schema if needed."""
    try:
        # Check if we need to run any schema updates
        from app.extensions import db
        
        # Create all tables
        db.create_all()
        
        # Check if we need to add default admin user
        from app.models import User
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(
                username='admin',
                is_admin=True
            )
            admin.set_password('AdminPassword123!')  # Change this in production
            db.session.add(admin)
            db.session.commit()
            print("Default admin user created. Username: admin, Password: AdminPassword123!")
            
    except Exception as e:
        print(f"Error updating schema: {e}")


def format_file_size(size_bytes):
    """Format file size in human readable format."""
    if size_bytes == 0:
        return "0 B"
    
    size_names = ["B", "KB", "MB", "GB", "TB"]
    import math
    i = int(math.floor(math.log(size_bytes, 1024)))
    p = math.pow(1024, i)
    s = round(size_bytes / p, 2)
    return f"{s} {size_names[i]}"


def calculate_storage_used():
    """Calculate total storage used by uploads."""
    total_size = 0
    upload_folder = current_app.config['UPLOAD_FOLDER']
    
    if os.path.exists(upload_folder):
        for dirpath, dirnames, filenames in os.walk(upload_folder):
            for filename in filenames:
                filepath = os.path.join(dirpath, filename)
                if os.path.exists(filepath):
                    total_size += os.path.getsize(filepath)
    
    return total_size


def create_thumbnail(image_path, thumbnail_path, size=(300, 300)):
    """Create thumbnail for image."""
    try:
        with Image.open(image_path) as image:
            # Convert to RGB if necessary
            if image.mode in ('RGBA', 'LA', 'P'):
                image = image.convert('RGB')
            
            # Create thumbnail
            image.thumbnail(size, Image.Resampling.LANCZOS)
            
            # Save thumbnail
            image.save(thumbnail_path, 'JPEG', quality=85, optimize=True)
            
        return True
    except Exception as e:
        print(f"Error creating thumbnail: {e}")
        return False


def allowed_file(filename):
    """Check if file extension is allowed."""
    return ('.' in filename and 
            filename.rsplit('.', 1)[1].lower() in current_app.config['ALLOWED_EXTENSIONS'])


def get_image_dimensions(image_path):
    """Get image dimensions."""
    try:
        with Image.open(image_path) as image:
            return image.size
    except Exception:
        return None, None


def optimize_image(image_path, max_width=1920, max_height=1080, quality=85):
    """Optimize image for web."""
    try:
        with Image.open(image_path) as image:
            # Convert to RGB if necessary
            if image.mode in ('RGBA', 'LA', 'P'):
                image = image.convert('RGB')
            
            # Resize if too large
            if image.width > max_width or image.height > max_height:
                image.thumbnail((max_width, max_height), Image.Resampling.LANCZOS)
            
            # Save optimized image
            image.save(image_path, 'JPEG', quality=quality, optimize=True)
            
        return True
    except Exception as e:
        print(f"Error optimizing image: {e}")
        return False


def get_stats():
    """Get dashboard statistics."""
    from app.models import Photo, Category, User
    from app.extensions import db
    
    stats = {
        'total_photos': Photo.query.count(),
        'total_categories': Category.query.count(),
        'total_views': db.session.query(db.func.sum(Photo.views)).scalar() or 0,
        'storage_used': calculate_storage_used(),
        'featured_photos': Photo.query.filter_by(featured=True).count()
    }
    
    return stats


def backup_database():
    """Create database backup."""
    import shutil
    from datetime import datetime
    
    db_path = current_app.config['DATABASE']
    backup_dir = 'backups'
    
    if not os.path.exists(backup_dir):
        os.makedirs(backup_dir)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    backup_path = os.path.join(backup_dir, f'photography_backup_{timestamp}.db')
    
    try:
        shutil.copy2(db_path, backup_path)
        return backup_path
    except Exception as e:
        print(f"Error creating backup: {e}")
        return None


def validate_image_file(file):
    """Validate uploaded image file."""
    if not file or not file.filename:
        return False, "No file selected"
    
    if not allowed_file(file.filename):
        return False, "File type not allowed"
    
    # Check file size (basic check, Flask will also check MAX_CONTENT_LENGTH)
    file.seek(0, 2)  # Seek to end
    size = file.tell()
    file.seek(0)  # Reset to beginning
    
    if size > current_app.config['MAX_CONTENT_LENGTH']:
        return False, "File too large"
    
    if size == 0:
        return False, "Empty file"
    
    return True, "Valid file"


def clean_old_files(directory, max_age_days=30):
    """Clean old files from directory."""
    import time
    from datetime import datetime, timedelta
    
    if not os.path.exists(directory):
        return
    
    cutoff_time = time.time() - (max_age_days * 24 * 60 * 60)
    
    for filename in os.listdir(directory):
        filepath = os.path.join(directory, filename)
        
        if os.path.isfile(filepath):
            file_time = os.path.getmtime(filepath)
            if file_time < cutoff_time:
                try:
                    os.remove(filepath)
                    print(f"Removed old file: {filepath}")
                except Exception as e:
                    print(f"Error removing file {filepath}: {e}")


def generate_sitemap():
    """Generate sitemap for SEO."""
    from app.models import Photo, Category
    from urllib.parse import urljoin
    
    base_url = current_app.config.get('BASE_URL', 'https://oussamaabiba.com')
    urls = []
    
    # Add main pages
    main_pages = ['', 'about', 'portfolio', 'services', 'contact']
    for page in main_pages:
        urls.append({
            'loc': urljoin(base_url, f'#{page}' if page else ''),
            'lastmod': '2024-01-01',
            'changefreq': 'monthly',
            'priority': '1.0' if not page else '0.8'
        })
    
    return urls