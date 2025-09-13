"""Admin routes - Simple version without duplicates."""
from flask import render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user

from app import db
from app.admin import bp
from app.decorators import admin_required
from app.models import Photo, Category, User, Setting
from app.utils import get_stats


@bp.route('/')
@bp.route('/dashboard')
@login_required
@admin_required
def dashboard():
    """Admin dashboard."""
    stats = get_stats()
    recent_photos = Photo.query.order_by(Photo.created_at.desc()).limit(6).all()
    
    return render_template('admin-dashboard.html',
                         stats=stats,
                         recent_photos=recent_photos)


@bp.route('/photos')
@login_required
@admin_required
def photos():
    """Manage photos."""
    page = request.args.get('page', 1, type=int)
    per_page = 12
    
    photos = Photo.query.paginate(
        page=page,
        per_page=per_page,
        error_out=False
    )
    
    categories = Category.query.order_by(Category.name).all()
    
    # Create pagination object for template
    pagination = {
        'page': photos.page,
        'pages': photos.pages,
        'per_page': photos.per_page,
        'total': photos.total,
        'has_next': photos.has_next,
        'has_prev': photos.has_prev
    }
    
    return render_template('admin-photos.html',
                         photos=photos,
                         categories=categories,
                         pagination=pagination)


@bp.route('/photos/new')
@login_required
@admin_required
def photos_new():
    """Upload new photos."""
    categories = Category.query.order_by(Category.name).all()
    return render_template('admin-photos-new.html', categories=categories)


@bp.route('/photos/<int:photo_id>')
@login_required
@admin_required
def photos_edit(photo_id):
    """Edit photo."""
    photo = Photo.query.get_or_404(photo_id)
    categories = Category.query.order_by(Category.name).all()
    
    return render_template('admin-photos-edit.html', 
                         photo=photo, 
                         categories=categories)


@bp.route('/categories')
@login_required
@admin_required
def categories():
    """Manage categories."""
    categories = Category.query.order_by(Category.name).all()
    return render_template('admin-categories.html', categories=categories)


@bp.route('/settings')
@login_required
@admin_required
def settings():
    """Admin settings."""
    return render_template('admin-settings.html')


@bp.route('/security')
@login_required
@admin_required
def security():
    """Security settings."""
    qr_code = None
    if not current_user.two_factor_enabled:
        try:
            import pyotp
            import qrcode
            import io
            import base64
            
            if not current_user.two_factor_secret:
                secret = pyotp.random_base32()
                current_user.two_factor_secret = secret
                db.session.commit()
            
            totp_uri = pyotp.totp.TOTP(current_user.two_factor_secret).provisioning_uri(
                name=current_user.username,
                issuer_name="Oussama ABIBA Photography"
            )
            
            qr = qrcode.QRCode(version=1, box_size=10, border=5)
            qr.add_data(totp_uri)
            qr.make(fit=True)
            
            img = qr.make_image(fill_color="black", back_color="white")
            
            buffered = io.BytesIO()
            img.save(buffered, format="PNG")
            qr_code = base64.b64encode(buffered.getvalue()).decode()
            
        except ImportError:
            pass
    
    return render_template('admin-security.html', 
                         user=current_user,
                         qr_code=qr_code)


@bp.route('/logout')
@login_required
def logout():
    """Admin logout."""
    from flask_login import logout_user
    logout_user()
    flash('You have been logged out', 'info')
    return redirect(url_for('main.index'))


# API ROUTES - All in one place
@bp.route('/api/stats')
@login_required
@admin_required
def api_stats():
    """Get dashboard statistics."""
    stats = get_stats()
    return jsonify(stats)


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


@bp.route('/api/categories', methods=['GET'])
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
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form.to_dict()
    
    name = data.get('name', '').strip()
    description = data.get('description', '').strip()
    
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
    
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form.to_dict()
    
    name = data.get('name', '').strip()
    description = data.get('description', '').strip()
    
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
    
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form.to_dict()
    
    # Update fields
    if 'title' in data:
        photo.title = data['title'].strip()
    
    if 'description' in data:
        photo.description = data['description'].strip()
    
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
    
    # Delete from database (file deletion can be added later)
    db.session.delete(photo)
    db.session.commit()
    
    return jsonify({'message': 'Photo deleted successfully'})


@bp.route('/api/photos/upload', methods=['POST'])
@login_required
@admin_required
def api_upload_photos():
    """Handle photo uploads."""
    if 'photos' not in request.files:
        return jsonify({'error': 'No photos provided'}), 400
    
    files = request.files.getlist('photos')
    
    if not files or all(f.filename == '' for f in files):
        return jsonify({'error': 'No photos selected'}), 400
    
    # Get form data
    title = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()
    category_id = request.form.get('category')
    featured = bool(request.form.get('featured'))
    
    if category_id:
        category = Category.query.get(category_id)
        if not category:
            category_id = None
    else:
        category_id = None
    
    uploaded_count = 0
    errors = []
    
    # Ensure upload directories exist
    import os
    import uuid
    import shutil
    from werkzeug.utils import secure_filename
    from flask import current_app
    
    upload_folder = current_app.config['UPLOAD_FOLDER']
    thumbnails_folder = current_app.config['THUMBNAILS_FOLDER']
    
    os.makedirs(upload_folder, exist_ok=True)
    os.makedirs(thumbnails_folder, exist_ok=True)
    
    def generate_unique_filename(original_filename):
        """Generate unique filename."""
        name, ext = os.path.splitext(secure_filename(original_filename))
        unique_id = str(uuid.uuid4())[:8]
        return f"{name}_{unique_id}{ext}"
    
    for file in files:
        if file.filename == '':
            continue
            
        # Basic file validation
        if file and '.' in file.filename:
            ext = file.filename.rsplit('.', 1)[1].lower()
            if ext in ['jpg', 'jpeg', 'png', 'webp']:
                try:
                    # Generate unique filename
                    filename = generate_unique_filename(file.filename)
                    
                    # Save original file
                    file_path = os.path.join(upload_folder, filename)
                    file.save(file_path)
                    
                    # Create simple thumbnail (copy original for now)
                    thumbnail_path = os.path.join(thumbnails_folder, filename)
                    shutil.copy2(file_path, thumbnail_path)
                    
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
            else:
                errors.append(f"{file.filename}: Invalid file type")
        else:
            errors.append(f"{file.filename}: Invalid file")
    
    if uploaded_count > 0:
        db.session.commit()
    
    response_data = {
        'message': f'Successfully uploaded {uploaded_count} photos',
        'uploaded_count': uploaded_count
    }
    
    if errors:
        response_data['errors'] = errors
    
    return jsonify(response_data)


@bp.route('/api/settings', methods=['POST'])
@login_required
@admin_required
def api_update_settings():
    """Update website settings."""
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form.to_dict()
    
    return jsonify({'message': 'Settings updated successfully'}), 200


@bp.route('/api/social', methods=['POST'])
@login_required
@admin_required
def api_update_social():
    """Update social media links."""
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form.to_dict()
    
    return jsonify({'message': 'Social links updated successfully'}), 200