"""Admin utility functions."""
import os
import shutil
from datetime import datetime, timedelta
from flask import current_app
from app.models import Photo, Category, User
from app.extensions import db


def cleanup_orphaned_files():
    """Clean up files that no longer have database entries."""
    upload_folder = current_app.config['UPLOAD_FOLDER']
    thumbnails_folder = current_app.config['THUMBNAILS_FOLDER']
    
    # Get all filenames from database
    db_filenames = set(photo.filename for photo in Photo.query.all())
    
    deleted_count = 0
    
    # Check upload folder
    if os.path.exists(upload_folder):
        for filename in os.listdir(upload_folder):
            if filename not in db_filenames:
                file_path = os.path.join(upload_folder, filename)
                try:
                    os.remove(file_path)
                    deleted_count += 1
                    current_app.logger.info(f"Deleted orphaned file: {filename}")
                except Exception as e:
                    current_app.logger.error(f"Error deleting {filename}: {e}")
    
    # Check thumbnails folder
    if os.path.exists(thumbnails_folder):
        for filename in os.listdir(thumbnails_folder):
            if filename not in db_filenames:
                file_path = os.path.join(thumbnails_folder, filename)
                try:
                    os.remove(file_path)
                    deleted_count += 1
                    current_app.logger.info(f"Deleted orphaned thumbnail: {filename}")
                except Exception as e:
                    current_app.logger.error(f"Error deleting thumbnail {filename}: {e}")
    
    return deleted_count


def regenerate_thumbnails():
    """Regenerate all thumbnails."""
    from app.utils import create_thumbnail
    
    upload_folder = current_app.config['UPLOAD_FOLDER']
    thumbnails_folder = current_app.config['THUMBNAILS_FOLDER']
    
    photos = Photo.query.all()
    success_count = 0
    error_count = 0
    
    for photo in photos:
        original_path = os.path.join(upload_folder, photo.filename)
        thumbnail_path = os.path.join(thumbnails_folder, photo.filename)
        
        if os.path.exists(original_path):
            if create_thumbnail(original_path, thumbnail_path):
                success_count += 1
            else:
                error_count += 1
                current_app.logger.error(f"Failed to create thumbnail for {photo.filename}")
        else:
            error_count += 1
            current_app.logger.error(f"Original file not found: {photo.filename}")
    
    return success_count, error_count


def export_data():
    """Export all data to JSON format."""
    import json
    
    data = {
        'export_date': datetime.utcnow().isoformat(),
        'photos': [],
        'categories': [],
        'settings': []
    }
    
    # Export photos
    for photo in Photo.query.all():
        data['photos'].append({
            'id': photo.id,
            'filename': photo.filename,
            'title': photo.title,
            'description': photo.description,
            'category_id': photo.category_id,
            'featured': photo.featured,
            'views': photo.views,
            'created_at': photo.created_at.isoformat() if photo.created_at else None,
            'updated_at': photo.updated_at.isoformat() if photo.updated_at else None
        })
    
    # Export categories
    for category in Category.query.all():
        data['categories'].append({
            'id': category.id,
            'name': category.name,
            'description': category.description,
            'created_at': category.created_at.isoformat() if category.created_at else None,
            'updated_at': category.updated_at.isoformat() if category.updated_at else None
        })
    
    # Export settings (excluding sensitive data)
    from app.models import Setting
    for setting in Setting.query.all():
        if not setting.key.startswith('secret_'):  # Skip sensitive settings
            data['settings'].append({
                'key': setting.key,
                'value': setting.value,
                'description': setting.description
            })
    
    return data


def import_data(data):
    """Import data from JSON format."""
    try:
        # Import categories first
        category_id_map = {}
        for cat_data in data.get('categories', []):
            category = Category(
                name=cat_data['name'],
                description=cat_data.get('description', '')
            )
            db.session.add(category)
            db.session.flush()  # Get the new ID
            category_id_map[cat_data['id']] = category.id
        
        # Import photos
        for photo_data in data.get('photos', []):
            # Map old category ID to new one
            old_cat_id = photo_data.get('category_id')
            new_cat_id = category_id_map.get(old_cat_id) if old_cat_id else None
            
            photo = Photo(
                filename=photo_data['filename'],
                title=photo_data['title'],
                description=photo_data.get('description', ''),
                category_id=new_cat_id,
                featured=photo_data.get('featured', False),
                views=photo_data.get('views', 0)
            )
            db.session.add(photo)
        
        # Import settings
        from app.models import Setting
        for setting_data in data.get('settings', []):
            Setting.set_setting(
                setting_data['key'],
                setting_data['value'],
                setting_data.get('description', '')
            )
        
        db.session.commit()
        return True, "Data imported successfully"
        
    except Exception as e:
        db.session.rollback()
        return False, f"Import failed: {str(e)}"


def get_storage_statistics():
    """Get detailed storage statistics."""
    from app.utils import calculate_storage_used, format_file_size
    
    upload_folder = current_app.config['UPLOAD_FOLDER']
    thumbnails_folder = current_app.config['THUMBNAILS_FOLDER']
    
    stats = {
        'total_size': 0,
        'original_size': 0,
        'thumbnail_size': 0,
        'file_count': 0,
        'largest_file': {'name': '', 'size': 0},
        'average_file_size': 0
    }
    
    file_sizes = []
    
    # Check original files
    if os.path.exists(upload_folder):
        for filename in os.listdir(upload_folder):
            filepath = os.path.join(upload_folder, filename)
            if os.path.isfile(filepath):
                size = os.path.getsize(filepath)
                stats['original_size'] += size
                stats['file_count'] += 1
                file_sizes.append(size)
                
                if size > stats['largest_file']['size']:
                    stats['largest_file'] = {'name': filename, 'size': size}
    
    # Check thumbnails
    if os.path.exists(thumbnails_folder):
        for filename in os.listdir(thumbnails_folder):
            filepath = os.path.join(thumbnails_folder, filename)
            if os.path.isfile(filepath):
                stats['thumbnail_size'] += os.path.getsize(filepath)
    
    stats['total_size'] = stats['original_size'] + stats['thumbnail_size']
    
    if file_sizes:
        stats['average_file_size'] = sum(file_sizes) / len(file_sizes)
    
    # Format sizes
    for key in ['total_size', 'original_size', 'thumbnail_size', 'average_file_size']:
        stats[f'{key}_formatted'] = format_file_size(stats[key])
    
    stats['largest_file']['size_formatted'] = format_file_size(stats['largest_file']['size'])
    
    return stats


def optimize_database():
    """Optimize database by removing unused data and analyzing tables."""
    try:
        # For SQLite, we can use VACUUM to optimize
        db.engine.execute('VACUUM')
        db.engine.execute('ANALYZE')
        return True, "Database optimized successfully"
    except Exception as e:
        return False, f"Database optimization failed: {str(e)}"


def get_system_info():
    """Get system information for admin dashboard."""
    import platform
    import sys
    
    info = {
        'python_version': sys.version,
        'platform': platform.platform(),
        'flask_version': None,
        'database_size': 0,
        'uptime': None
    }
    
    # Get Flask version
    try:
        import flask
        info['flask_version'] = flask.__version__
    except:
        pass
    
    # Get database size
    try:
        db_path = current_app.config.get('DATABASE')
        if db_path and os.path.exists(db_path):
            info['database_size'] = os.path.getsize(db_path)
            info['database_size_formatted'] = format_file_size(info['database_size'])
    except:
        pass
    
    return info


def create_backup():
    """Create a backup of the database and uploads."""
    from app.utils import backup_database
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    backup_dir = f'backups/backup_{timestamp}'
    
    try:
        os.makedirs(backup_dir, exist_ok=True)
        
        # Backup database
        db_backup = backup_database()
        if db_backup:
            shutil.move(db_backup, os.path.join(backup_dir, 'database.db'))
        
        # Backup uploads
        upload_folder = current_app.config['UPLOAD_FOLDER']
        if os.path.exists(upload_folder):
            shutil.copytree(upload_folder, os.path.join(backup_dir, 'uploads'))
        
        # Create metadata file
        metadata = {
            'backup_date': datetime.utcnow().isoformat(),
            'photo_count': Photo.query.count(),
            'category_count': Category.query.count(),
            'database_size': os.path.getsize(current_app.config.get('DATABASE', '')),
            'upload_size': calculate_storage_used()
        }
        
        import json
        with open(os.path.join(backup_dir, 'metadata.json'), 'w') as f:
            json.dump(metadata, f, indent=2)
        
        return True, f"Backup created successfully: {backup_dir}"
        
    except Exception as e:
        return False, f"Backup failed: {str(e)}"