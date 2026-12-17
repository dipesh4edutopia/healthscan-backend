"""
Routes Package
"""

from app.routes.auth_routes import auth_bp
from app.routes.coupon_routes import coupon_bp, admin_coupon_bp

__all__ = ['auth_bp', 'coupon_bp', 'admin_coupon_bp']
