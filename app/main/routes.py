"""Main/public routes."""
from flask import render_template, request, jsonify, flash, redirect, url_for
from app.main import bp
from app.models import Photo, Category, Testimonial, Setting
from app.security import sanitize_input, rate_limit
from app.extensions import db


@bp.route('/')
def index():
    """Homepage."""
    # Get featured categories with photos
    categories = Category.query.all()
    featured_categories = []
    
    for category in categories:
        featured_photo = category.photos.filter_by(featured=True).first()
        if featured_photo:
            # Don't try to set the property, just add to our list
            featured_categories.append({
                'category': category,
                'featured_photo': featured_photo
            })
    
    # Get testimonials
    testimonials = Testimonial.query.filter_by(featured=True).all()
    
    return render_template('index.html', 
                         categories=featured_categories,
                         testimonials=testimonials)


@bp.route('/portfolio')
def portfolio():
    """Portfolio page."""
    categories = Category.query.all()
    
    # Get all featured photos organized by category
    portfolio_data = []
    for category in categories:
        photos = category.photos.filter_by(featured=True).all()
        if photos:
            portfolio_data.append({
                'category': category,
                'photos': photos
            })
    
    return render_template('portfolio.html', portfolio_data=portfolio_data)


@bp.route('/portfolio/<int:category_id>')
def portfolio_category(category_id):
    """Portfolio category page."""
    category = Category.query.get_or_404(category_id)
    photos = category.photos.all()
    
    return render_template('portfolio_category.html', 
                         category=category, 
                         photos=photos)


@bp.route('/photo/<int:photo_id>')
def photo_detail(photo_id):
    """Photo detail page."""
    photo = Photo.query.get_or_404(photo_id)
    
    # Increment view count
    photo.increment_views()
    
    # Get related photos from same category
    related_photos = []
    if photo.category:
        related_photos = photo.category.photos.filter(
            Photo.id != photo.id
        ).limit(6).all()
    
    return render_template('photo_detail.html', 
                         photo=photo, 
                         related_photos=related_photos)


@bp.route('/contact', methods=['GET', 'POST'])
@rate_limit(max_requests=5, window=300)  # 5 requests per 5 minutes
def contact():
    """Contact form."""
    if request.method == 'POST':
        # Get form data
        name = sanitize_input(request.form.get('name', ''))
        email = sanitize_input(request.form.get('email', ''))
        project_type = sanitize_input(request.form.get('project_type', ''))
        message = sanitize_input(request.form.get('message', ''), allow_html=True)
        
        # Basic validation
        if not all([name, email, message]):
            if request.is_json:
                return jsonify({'error': 'All required fields must be filled'}), 400
            flash('All required fields must be filled', 'error')
            return redirect(url_for('main.contact'))
        
        # Email validation
        import re
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, email):
            if request.is_json:
                return jsonify({'error': 'Invalid email address'}), 400
            flash('Invalid email address', 'error')
            return redirect(url_for('main.contact'))
        
        # Here you would typically send an email or save to database
        # For now, we'll just show a success message
        
        if request.is_json:
            return jsonify({'message': 'Message sent successfully'}), 200
        
        flash('Thank you for your message! I will get back to you soon.', 'success')
        return redirect(url_for('main.contact'))
    
    return render_template('contact.html')


@bp.route('/about')
def about():
    """About page."""
    # Get photographer info from settings
    about_text = Setting.get_setting('about_text', 
        'Born and raised in Marrakech, my photography is deeply influenced by the rich tapestry of colors, textures, and cultural narratives that define this historic city.')
    
    experience_years = Setting.get_setting('experience_years', '10')
    
    return render_template('about.html', 
                         about_text=about_text,
                         experience_years=experience_years)


@bp.route('/services')
def services():
    """Services page."""
    # Get services from settings or use default
    services = [
        {
            'name': 'Luxury Travel Photography',
            'description': 'Elevating the visual identity of premium hospitality businesses with bespoke photography solutions.',
            'icon': '📸'
        },
        {
            'name': 'Cultural Portrait Sessions',
            'description': 'Capturing authentic personal narratives in the vibrant context of Moroccan heritage.',
            'icon': '👤'
        },
        {
            'name': 'Architectural Documentation',
            'description': 'Showcasing the unique structural elements and design philosophy of Moroccan architecture.',
            'icon': '🏢'
        },
        {
            'name': 'Creative Direction',
            'description': 'Conceptual development and artistic guidance for projects requiring sophisticated visual narratives.',
            'icon': '✏️'
        },
        {
            'name': 'Destination Cinematography',
            'description': 'Dynamic visual storytelling that captures the essence of Marrakech and Morocco.',
            'icon': '🎥'
        },
        {
            'name': 'Post-Production Excellence',
            'description': 'Refined editing and color grading services to perfect the aesthetic quality of visual content.',
            'icon': '💻'
        }
    ]
    
    return render_template('services.html', services=services)


@bp.route('/api/photos')
def api_photos():
    """API endpoint for photos."""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 12, type=int)
    category_id = request.args.get('category_id', type=int)
    featured_only = request.args.get('featured', False, type=bool)
    
    # Build query
    query = Photo.query
    
    if category_id:
        query = query.filter_by(category_id=category_id)
    
    if featured_only:
        query = query.filter_by(featured=True)
    
    # Paginate
    photos = query.order_by(Photo.created_at.desc()).paginate(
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
            'url': url_for('static', filename=f'uploads/{photo.filename}'),
            'thumbnail_url': url_for('static', filename=f'uploads/thumbnails/{photo.filename}')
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


@bp.route('/api/categories')
def api_categories():
    """API endpoint for categories."""
    categories = Category.query.all()
    
    return jsonify({
        'categories': [{
            'id': category.id,
            'name': category.name,
            'description': category.description,
            'photo_count': category.photo_count
        } for category in categories]
    })


@bp.route('/sitemap.xml')
def sitemap():
    """Generate sitemap."""
    from app.utils import generate_sitemap
    
    urls = generate_sitemap()
    
    sitemap_xml = '<?xml version="1.0" encoding="UTF-8"?>\n'
    sitemap_xml += '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    
    for url in urls:
        sitemap_xml += '  <url>\n'
        sitemap_xml += f'    <loc>{url["loc"]}</loc>\n'
        sitemap_xml += f'    <lastmod>{url["lastmod"]}</lastmod>\n'
        sitemap_xml += f'    <changefreq>{url["changefreq"]}</changefreq>\n'
        sitemap_xml += f'    <priority>{url["priority"]}</priority>\n'
        sitemap_xml += '  </url>\n'
    
    sitemap_xml += '</urlset>'
    
    from flask import Response
    return Response(sitemap_xml, mimetype='application/xml')


@bp.route('/robots.txt')
def robots():
    """Generate robots.txt."""
    from flask import Response
    
    robots_txt = """User-agent: *
Allow: /
Allow: /static/

Disallow: /admin/
Disallow: /auth/

Sitemap: https://oussamaabiba.com/sitemap.xml
"""
    
    return Response(robots_txt, mimetype='text/plain')