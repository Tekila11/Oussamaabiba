"""Admin API endpoints."""
import os
from flask import request, jsonify, current_app, url_for
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

from app.admin import bp
from app.decorators import admin_required
from app.models import Photo, Category, Setting, User
from app.extensions import db
from app.security import sanitize_input, validate_file_upload, generate_unique_filename
from app.utils import (
    create_thumbnail, 
    optimize_image, 
    get_stats, 
    validate_image_file,
    allowed_file
)


@bp.route('/api/stats')
@login_required
@admin_required
def api_stats():
    """Get dashboard statistics."""
    stats = get_stats()
    return jsonify(stats)


@bp.route('/api/photos')
@login_required
@admin_required
def api_photos():
    """Get photos with pagination and filters."""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 12, type=int)
    category_id = request.args.get('category', type=int)
    search = request.args.get('search', '').strip()
    featured = request.args.get('featured', type=bool)
    sort_by = request.args.get('sort_by', 'created_at')
    sort_order = request.args.get('sort_order', 'desc')
    
    # Build query
    query = Photo.query
    
    if category_id:
        query = query.filter_by(category_id=category_id)
    
    if search:
        query = query.filter(Photo.title.contains(search))
    
    if featured:
        query = query.filter_by(featured=True)
    
    # Sorting
    if sort_by == 'title':
        order_column = Photo.title
    elif sort_by == 'views':
        order_column = Photo.views
    else:
        order_column = Photo.created_at
    
    if sort_order == 'asc':
        query = query.order_by(order_column.asc())
    else:
        query = query.order_by(order_column.desc())
    
    # Paginate
    photos = query.paginate(
        page=page,
        per_page=per_page,
        error_out=False
    )
    
    return jsonify({
        'photos': [{
            'id': photo.id,
            'title': photo.title,
            'description': photo.description,
            'filename': photo.filename,
            'category_name': photo.category_name,
            'featured': photo.featured,
            'views': photo.views,
            'created_at': photo.created_at.isoformat(),
            'thumbnail_url': url_for('static', filename=f'uploads/thumbnails/{photo.filename}'),
            'full_url': url_for('static', filename=f'uploads/{photo.filename}')
        } for photo in photos.items],
        'pagination': {
            'page': photos.page,
            'pages': photos.pages,
            'per_page': photos.per_page,
            'total': photos.total,
            'has_next': photos.has_next,
            'has_prev': photos.has_prev
        }
    })


@bp.route('/api/photos/recent')
@login_required
@admin_required
def api_recent_photos():
    """Get recent photos for dashboard."""
    photos = Photo.query.order_by(Photo.created_at.desc()).limit(6).all()
    
    return jsonify({
        'photos': [{
            'id': photo.id,
            'title': photo.title,
            'category': photo.category_name or 'Uncategorized',
            'thumbnail_url': url_for('static', filename=f'uploads/thumbnails/{photo.filename}')
        } for photo in photos]
    })


@bp.route('/api/photos/<int:photo_id>')
@login_required
@admin_required
def api_photo(photo_id):
    """Get single photo details."""
    photo = Photo.query.get_or_404(photo_id)
    
    return jsonify({
        'photo': {
            'id': photo.id,
            'title': photo.title,
            'description': photo.description,
            'filename': photo.filename,
            'category_id': photo.category_id,
            'category_name': photo.category_name,
            'featured': photo.featured,
            'views': photo.views,
            'created_at': photo.created_at.isoformat(),
            'full_url': url_for('static', filename=f'uploads/{photo.filename}')
        }
    })


@bp.route('/api/photos/<int:photo_id>', methods=['PUT'])
@login_required
@admin_required
def api_update_photo(photo_id):
    """Update photo."""
    photo = Photo.query.get_or_404(photo_id)
    data = request.get_json()
    
    # Update fields
    if 'title' in data:
        photo.title = sanitize_input(data['title'])
    
    if 'description' in data:
        photo.description = sanitize_input(data['description'], allow_html=True)
    
    if 'category_id' in data:
        category_id = data['category_id']
        if category_id:
            category = Category.query.get(category_id)
            if category:
                photo.category_id = category_id
        else:
            photo.category_id = None
    
    if 'featured' in data:
        photo.featured = bool(data['featured'])
    
    db.session.commit()
    
    return jsonify({'message': 'Photo updated successfully'})


@bp.route('/api/photos/<int:photo_id>', methods=['DELETE'])
@login_required
@admin_required
def api_delete_photo(photo_id):
    """Delete photo."""
    photo = Photo.query.get_or_404(photo_id)
    
    # Delete files
    upload_folder = current_app.config['UPLOAD_FOLDER']
    thumbnails_folder = current_app.config['THUMBNAILS_FOLDER']
    
    photo_path = os.path.join(upload_folder, photo.filename)
    thumbnail_path = os.path.join(thumbnails_folder, photo.filename)
    
    # Remove files if they exist
    for file_path in [photo_path, thumbnail_path]:
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
            except Exception as e:
                current_app.logger.error(f"Error deleting file {file_path}: {e}")
    
    # Delete from database
    db.session.delete(photo)
    db.session.commit()
    
    return jsonify({'message': 'Photo deleted successfully'})


@bp.route('/api/photos/upload', methods=['POST'])
@login_required
@admin_required
def api_upload_photos():
    """Upload multiple photos."""
    if 'photos' not in request.files:
        return jsonify({'error': 'No photos provided'}), 400
    
    files = request.files.getlist('photos')
    
    if not files or all(f.filename == '' for f in files):
        return jsonify({'error': 'No photos selected'}), 400
    
    # Get form data
    title = sanitize_input(request.form.get('title', ''))
    description = sanitize_input(request.form.get('description', ''), allow_html=True)
    category_id = request.form.get('category')
    featured = bool(request.form.get('featured'))
    
    if category_id:
        category = Category.query.get(category_id)
        if not category:
            category_id = None
    else:
        category_id = None
    
    upload_folder = current_app.config['UPLOAD_FOLDER']
    thumbnails_folder = current_app.config['THUMBNAILS_FOLDER']
    
    uploaded_count = 0
    errors = []
    
    for file in files:
        if file.filename == '':
            continue
        
        # Validate file
        is_valid, error_msg = validate_image_file(file)
        if not is_valid:
            errors.append(f"{file.filename}: {error_msg}")
            continue
        
        try:
            # Generate unique filename
            filename = generate_unique_filename(file.filename)
            
            # Save original file
            file_path = os.path.join(upload_folder, filename)
            file.save(file_path)
            
            # Optimize image
            optimize_image(file_path)
            
            # Create thumbnail
            thumbnail_path = os.path.join(thumbnails_folder, filename)
            create_thumbnail(file_path, thumbnail_path)
            
            # Create database entry
            photo_title = title if title else os.path.splitext(file.filename)[0]
            
            photo = Photo(
                filename=filename,
                title=photo_title,
                description=description,
                category_id=category_id,
                featured=featured
            )
            
            db.session.add(photo)
            uploaded_count += 1
            
        except Exception as e:
            errors.append(f"{file.filename}: {str(e)}")
            # Clean up file if it was saved
            if 'file_path' in locals() and os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except:
                    pass
    
    db.session.commit()
    
    response_data = {
        'message': f'Successfully uploaded {uploaded_count} photos',
        'uploaded_count': uploaded_count
    }
    
    if errors:
        response_data['errors'] = errors
    
    return jsonify(response_data)


@bp.route('/api/categories')
@login_required
@admin_required
def api_categories():
    """Get all categories."""
    categories = Category.query.order_by(Category.name).all()
    
    return jsonify({
        'categories': [{
            'id': category.id,
            'name': category.name,
            'description': category.description,
            'photo_count': category.photo_count
        } for category in categories]
    })


@bp.route('/api/categories', methods=['POST'])
@login_required
@admin_required
def api_create_category():
    """Create new category."""
    data = request.get_json()
    
    name = sanitize_input(data.get('name', ''))
    description = sanitize_input(data.get('description', ''), allow_html=True)
    
    if not name:
        return jsonify({'error': 'Category name is required'}), 400
    
    # Check if category already exists
    existing = Category.query.filter_by(name=name).first()
    if existing:
        return jsonify({'error': 'Category already exists'}), 400
    
    category = Category(name=name, description=description)
    db.session.add(category)
    db.session.commit()
    
    return jsonify({'message': 'Category created successfully'})


@bp.route('/api/categories/<int:category_id>', methods=['PUT'])
@login_required
@admin_required
def api_update_category(category_id):
    """Update category."""
    category = Category.query.get_or_404(category_id)
    data = request.get_json()
    
    name = sanitize_input(data.get('name', ''))
    description = sanitize_input(data.get('description', ''), allow_html=True)
    
    if not name:
        return jsonify({'error': 'Category name is required'}), 400
    
    # Check if another category has this name
    existing = Category.query.filter(
        Category.name == name,
        Category.id != category_id
    ).first()
    
    if existing:
        return jsonify({'error': 'Category name already exists'}), 400
    
    category.name = name
    category.description = description
    db.session.commit()
    
    return jsonify({'message': 'Category updated successfully'})


@bp.route('/api/categories/<int:category_id>', methods=['DELETE'])
@login_required
@admin_required
def api_delete_category(category_id):
    """Delete category."""
    category = Category.query.get_or_404(category_id)
    
    # Remove category from photos
    Photo.query.filter_by(category_id=category_id).update({'category_id': None})
    
    # Delete category
    db.session.delete(category)
    db.session.commit()
    
    return jsonify({'message': 'Category deleted successfully'})


@bp.route('/api/settings', methods=['POST'])
@login_required
@admin_required
def api_update_settings():
    """Update website settings."""
    data = request.get_json()
    
    settings_map = {
        'site_name': 'Site Name',
        'site_description': 'Site Description',
        'contact_email': 'Contact Email',
        'contact_phone': 'Contact Phone',
        'contact_address': 'Contact Address'
    }
    
    for key, description in settings_map.items():
        if key in data:
            value = sanitize_input(data[key])
            Setting.set_setting(key, value, description)
    
    return jsonify({'message': 'Settings updated successfully'})


@bp.route('/api/social', methods=['POST'])
@login_required
@admin_required
def api_update_social():
    """Update social media links."""
    data = request.get_json()
    
    social_map = {
        'instagram': 'Instagram URL',
        'facebook': 'Facebook URL',
        'twitter': 'Twitter URL',
        'linkedin': 'LinkedIn URL'
    }
    
    for key, description in social_map.items():
        if key in data:
            value = sanitize_input(data[key])
            Setting.set_setting(f'social_{key}', value, description)
    
    return jsonify({'message': 'Social links updated successfully'})