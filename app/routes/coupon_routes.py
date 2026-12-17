"""Public coupon validation plus admin and server-to-server coupon operations."""

import hmac
from functools import wraps
from flask import Blueprint, g, jsonify, request

from app.config import Config
from app.middleware import require_auth, require_role
from app.services.coupon_service import CouponError, CouponService
from app.services.auth_service import AuthService


coupon_bp = Blueprint('coupons', __name__, url_prefix='/api/v1/coupons')
admin_coupon_bp = Blueprint('admin_coupons', __name__, url_prefix='/api/v1/admin')


@admin_coupon_bp.before_request
def check_current_admin_access():
    if request.method == 'OPTIONS':
        return None

    @require_auth
    def verify():
        profile = AuthService.get_user_profile(g.current_user_id, g.current_app_id)
        if not profile or not profile.get('is_active') or not profile.get('app_access_active') or profile.get('role') != 'admin':
            return jsonify({'error': 'Forbidden', 'message': 'Administrator access is required.'}), 403
        return None

    return verify()


def _payload():
    return request.get_json(silent=True) or {}


def _error(error: CouponError):
    return jsonify({'error': error.code, 'message': str(error)}), error.status


@coupon_bp.route('/validate', methods=['POST'])
@require_auth
def validate_coupon():
    """Preview a discount. The current JWT app/user context is authoritative."""
    data = _payload()
    try:
        result = CouponService.validate(
            code=data.get('code'), app_id=g.current_app_id, user_id=g.current_user_id, context=data,
        )
        return jsonify(result), 200
    except CouponError as error:
        return _error(error)


@coupon_bp.route('/internal/redeem', methods=['POST'])
def redeem_coupon_after_trusted_order():
    """For a payment webhook/custom checkout server only; never call from mobile/web clients."""
    expected = Config.COUPON_INTERNAL_REDEMPTION_SECRET
    supplied = request.headers.get('X-Coupon-Redemption-Secret', '')
    if not expected:
        return jsonify({'error': 'CouponRedemptionNotConfigured', 'message': 'Internal coupon redemption is not configured.'}), 503
    if not hmac.compare_digest(supplied, expected):
        return jsonify({'error': 'Unauthorized', 'message': 'Invalid internal redemption credential.'}), 401
    data = _payload()
    try:
        result = CouponService.redeem_internal(
            code=data.get('code'), app_key=data.get('app_key'), user_id=data.get('user_id'),
            order_id=data.get('order_id'), idempotency_key=data.get('idempotency_key'), context=data,
        )
        return jsonify(result), 200
    except CouponError as error:
        return _error(error)


@admin_coupon_bp.route('/apps', methods=['GET'])
@require_auth
@require_role('admin')
def list_apps():
    return jsonify({'apps': CouponService.list_apps()}), 200


@admin_coupon_bp.route('/coupon-campaigns', methods=['GET', 'POST'])
@require_auth
@require_role('admin')
def campaigns():
    try:
        if request.method == 'GET':
            return jsonify({'campaigns': CouponService.list_campaigns()}), 200
        return jsonify({'campaign': CouponService.create_campaign(_payload(), g.current_user_id)}), 201
    except CouponError as error:
        return _error(error)


@admin_coupon_bp.route('/coupons', methods=['GET', 'POST'])
@require_auth
@require_role('admin')
def coupons():
    try:
        if request.method == 'GET':
            return jsonify({'coupons': CouponService.list_coupons(request.args.to_dict())}), 200
        return jsonify({'coupon': CouponService.create_coupon(_payload(), g.current_user_id)}), 201
    except CouponError as error:
        return _error(error)


@admin_coupon_bp.route('/coupons/<coupon_id>', methods=['PATCH'])
@require_auth
@require_role('admin')
def update_coupon(coupon_id):
    try:
        return jsonify({'coupon': CouponService.update_coupon(coupon_id, _payload(), g.current_user_id)}), 200
    except CouponError as error:
        return _error(error)


@admin_coupon_bp.route('/coupon-redemptions/<redemption_id>/reverse', methods=['POST'])
@require_auth
@require_role('admin')
def reverse_redemption(redemption_id):
    try:
        reason = str(_payload().get('reason') or '').strip()
        if not reason:
            raise CouponError('InvalidReversal', 'A reversal reason is required.')
        return jsonify({'redemption': CouponService.reverse_redemption(redemption_id, reason, g.current_user_id)}), 200
    except CouponError as error:
        return _error(error)


@admin_coupon_bp.route('/reports/coupons', methods=['GET'])
@require_auth
@require_role('admin')
def coupon_report():
    return jsonify(CouponService.report()), 200
