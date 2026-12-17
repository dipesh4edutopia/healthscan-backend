"""Smoke tests for coupon route protection; business tests require the coupon migration schema."""


def test_coupon_preview_requires_a_session(client):
    response = client.post('/api/v1/coupons/validate', json={'code': 'WELCOME20'})
    assert response.status_code == 401
    assert response.get_json()['error'] == 'Unauthorized'


def test_admin_coupon_routes_require_a_session(client):
    response = client.get('/api/v1/admin/coupons')
    assert response.status_code == 401
    assert response.get_json()['error'] == 'Unauthorized'


def test_internal_redemption_is_disabled_without_a_secret(client):
    response = client.post('/api/v1/coupons/internal/redeem', json={})
    assert response.status_code == 503
    assert response.get_json()['error'] == 'CouponRedemptionNotConfigured'
