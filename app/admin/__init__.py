"""Admin blueprint."""
from flask import Blueprint

bp = Blueprint('admin', __name__)

# Import routes ONLY - no API imports
from app.admin import routes