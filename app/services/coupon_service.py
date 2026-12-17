"""Centralized, app-scoped coupon rules and audit-safe redemption operations."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Dict, Iterable, Optional

from app.database import get_db_cursor
from app.services.auth_service import AuthService


class CouponError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code, self.status = code, status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _normalise_code(value: Any) -> str:
    code = str(value or '').strip().upper()
    if not code or len(code) > 64:
        raise CouponError('InvalidCouponCode', 'Enter a coupon code between 1 and 64 characters.')
    return code


def _amount(value: Any, field: str, allow_zero: bool = True) -> Decimal:
    try:
        parsed = Decimal(str(value)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError, TypeError):
        raise CouponError('InvalidAmount', f'{field} must be a valid amount.')
    if parsed < 0 or (not allow_zero and parsed == 0):
        raise CouponError('InvalidAmount', f'{field} must be positive.')
    return parsed


def _serialize(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _serialize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_serialize(item) for item in value]
    return value


class CouponService:
    """All coupon state transitions live here; clients receive calculated results only."""

    @staticmethod
    def list_apps() -> list[dict]:
        with get_db_cursor() as cursor:
            cursor.execute("SELECT id, app_key, display_name, is_active, created_at FROM public.apps ORDER BY display_name;")
            return [_serialize(dict(row)) for row in cursor.fetchall()]

    @staticmethod
    def _fetch_coupon(cursor, normalized_code: str, for_update: bool = False) -> Optional[dict]:
        cursor.execute(
            f"""
            SELECT c.*, campaign.status AS campaign_status, campaign.starts_at AS campaign_starts_at,
                   campaign.ends_at AS campaign_ends_at
            FROM public.coupons c
            LEFT JOIN public.coupon_campaigns campaign ON campaign.id = c.campaign_id
            WHERE c.normalized_code = %s
            {'FOR UPDATE OF c' if for_update else ''};
            """,
            (normalized_code,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

    @staticmethod
    def _assert_scope(cursor, coupon: dict, app_id: str) -> None:
        if coupon['scope'] == 'all_apps':
            return
        cursor.execute("SELECT 1 FROM public.coupon_apps WHERE coupon_id = %s AND app_id = %s;", (coupon['id'], app_id))
        if not cursor.fetchone():
            raise CouponError('CouponNotAvailable', 'This coupon is not available in this app.', 404)

    @staticmethod
    def _assert_live(coupon: dict) -> None:
        now = _now()
        if coupon['status'] != 'active':
            raise CouponError('CouponUnavailable', 'This coupon is not active.', 409)
        if coupon.get('starts_at') and coupon['starts_at'] > now:
            raise CouponError('CouponNotStarted', 'This coupon is not available yet.', 409)
        if coupon.get('expires_at') and coupon['expires_at'] <= now:
            raise CouponError('CouponExpired', 'This coupon has expired.', 409)
        if coupon.get('campaign_status') and coupon['campaign_status'] != 'active':
            raise CouponError('CampaignUnavailable', 'This coupon campaign is not active.', 409)
        if coupon.get('campaign_starts_at') and coupon['campaign_starts_at'] > now:
            raise CouponError('CampaignNotStarted', 'This coupon campaign is not available yet.', 409)
        if coupon.get('campaign_ends_at') and coupon['campaign_ends_at'] <= now:
            raise CouponError('CampaignExpired', 'This coupon campaign has ended.', 409)

    @staticmethod
    def _assert_eligibility(cursor, coupon: dict, app_id: str, user_id: str, context: dict) -> Decimal:
        currency = str(context.get('currency') or '').strip().upper()
        if len(currency) != 3:
            raise CouponError('InvalidCurrency', 'currency must be a three-letter ISO code.')
        cart_amount = _amount(context.get('cart_amount'), 'cart_amount')
        if coupon.get('currency') and currency != str(coupon['currency']).upper():
            raise CouponError('CurrencyMismatch', 'This coupon is not valid for the selected currency.', 409)
        if cart_amount < Decimal(str(coupon['minimum_order_amount'])):
            raise CouponError('MinimumOrderNotMet', 'The minimum order amount has not been met.', 409)
        if context.get('has_existing_discount') and not coupon['stackable']:
            raise CouponError('CouponNotStackable', 'This coupon cannot be combined with another discount.', 409)
        product_ids = coupon.get('eligible_product_ids') or []
        if product_ids and context.get('product_id') not in product_ids:
            raise CouponError('ProductNotEligible', 'This coupon is not valid for the selected product.', 409)
        plan_keys = coupon.get('eligible_plan_keys') or []
        if plan_keys and context.get('plan_key') not in plan_keys:
            raise CouponError('PlanNotEligible', 'This coupon is not valid for the selected plan.', 409)
        if coupon['new_users_only']:
            cursor.execute(
                """SELECT 1 FROM public.payment_transactions
                   WHERE user_id = %s AND app_id = %s AND status = 'success' LIMIT 1;""",
                (user_id, app_id),
            )
            if cursor.fetchone():
                raise CouponError('NewUsersOnly', 'This coupon is for new customers only.', 409)
        cursor.execute(
            """SELECT count(*) AS count FROM public.coupon_redemptions
               WHERE coupon_id = %s AND user_id = %s AND status = 'redeemed';""",
            (coupon['id'], user_id),
        )
        used_by_user = int(cursor.fetchone()['count'])
        if coupon.get('per_user_usage_limit') is not None and used_by_user >= coupon['per_user_usage_limit']:
            raise CouponError('UserUsageLimitReached', 'You have already used this coupon the allowed number of times.', 409)
        if coupon.get('total_usage_limit') is not None and coupon['redemption_count'] >= coupon['total_usage_limit']:
            raise CouponError('CouponExhausted', 'This coupon has reached its usage limit.', 409)
        value = Decimal(str(coupon['discount_value']))
        discount = cart_amount * value / Decimal('100') if coupon['discount_type'] == 'percentage' else value
        if coupon.get('maximum_discount_amount') is not None:
            discount = min(discount, Decimal(str(coupon['maximum_discount_amount'])))
        return min(discount.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP), cart_amount)

    @classmethod
    def validate(cls, *, code: str, app_id: str, user_id: str, context: dict) -> dict:
        normalized = _normalise_code(code)
        with get_db_cursor() as cursor:
            coupon = cls._fetch_coupon(cursor, normalized)
            if not coupon:
                raise CouponError('CouponNotFound', 'That coupon code is not valid.', 404)
            cls._assert_live(coupon)
            cls._assert_scope(cursor, coupon, app_id)
            discount = cls._assert_eligibility(cursor, coupon, app_id, user_id, context)
        return _serialize({
            'valid': True, 'coupon_id': str(coupon['id']), 'code': coupon['code'],
            'discount_type': coupon['discount_type'], 'discount_value': coupon['discount_value'],
            'discount_amount': discount, 'currency': str(context['currency']).upper(),
            'stackable': coupon['stackable'], 'message': 'Coupon applied successfully.',
        })

    @classmethod
    def redeem_internal(cls, *, code: str, app_key: str, user_id: str, order_id: str,
                         idempotency_key: str, context: dict) -> dict:
        """Commit a redemption after a trusted checkout/order service confirms payment."""
        if not str(order_id or '').strip() or not str(idempotency_key or '').strip():
            raise CouponError('BadRequest', 'order_id and idempotency_key are required.')
        normalized = _normalise_code(code)
        with get_db_cursor(commit=True) as cursor:
            app = AuthService.resolve_app(app_key, cursor=cursor)
            cursor.execute(
                "SELECT * FROM public.coupon_redemptions WHERE app_id = %s AND idempotency_key = %s;",
                (app['id'], idempotency_key),
            )
            existing = cursor.fetchone()
            if existing:
                return _serialize({'idempotent': True, 'redemption': dict(existing)})
            coupon = cls._fetch_coupon(cursor, normalized, for_update=True)
            if not coupon:
                raise CouponError('CouponNotFound', 'That coupon code is not valid.', 404)
            cls._assert_live(coupon)
            cls._assert_scope(cursor, coupon, app['id'])
            discount = cls._assert_eligibility(cursor, coupon, app['id'], user_id, context)
            cursor.execute(
                """INSERT INTO public.coupon_redemptions
                   (coupon_id, app_id, user_id, order_id, idempotency_key, cart_amount, discount_amount,
                    currency, product_id, plan_key)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *;""",
                (coupon['id'], app['id'], user_id, order_id, idempotency_key,
                 _amount(context['cart_amount'], 'cart_amount'), discount,
                 str(context['currency']).upper(), context.get('product_id'), context.get('plan_key')),
            )
            redemption = dict(cursor.fetchone())
            cursor.execute(
                "UPDATE public.coupons SET redemption_count = redemption_count + 1, updated_at = NOW() WHERE id = %s;",
                (coupon['id'],),
            )
        return _serialize({'idempotent': False, 'redemption': redemption})

    @staticmethod
    def _audit(cursor, *, action: str, admin_user_id: str, coupon_id=None, campaign_id=None, old=None, new=None):
        cursor.execute(
            """INSERT INTO public.coupon_audit_logs
               (coupon_id, campaign_id, admin_user_id, action, old_values, new_values)
               VALUES (%s,%s,%s,%s,%s::jsonb,%s::jsonb);""",
            (coupon_id, campaign_id, admin_user_id, action, json.dumps(_serialize(old)) if old else None,
             json.dumps(_serialize(new)) if new else None),
        )

    @staticmethod
    def create_campaign(data: dict, admin_user_id: str) -> dict:
        name = str(data.get('name') or '').strip()
        if not name:
            raise CouponError('InvalidCampaign', 'Campaign name is required.')
        with get_db_cursor(commit=True) as cursor:
            cursor.execute(
                """INSERT INTO public.coupon_campaigns (name, description, status, starts_at, ends_at, created_by)
                   VALUES (%s,%s,%s,%s,%s,%s) RETURNING *;""",
                (name, data.get('description'), data.get('status', 'draft'), data.get('starts_at'), data.get('ends_at'), admin_user_id),
            )
            campaign = dict(cursor.fetchone())
            CouponService._audit(cursor, action='campaign_created', admin_user_id=admin_user_id, campaign_id=campaign['id'], new=campaign)
        return _serialize(campaign)

    @staticmethod
    def list_campaigns() -> list[dict]:
        with get_db_cursor() as cursor:
            cursor.execute("SELECT * FROM public.coupon_campaigns ORDER BY created_at DESC;")
            return [_serialize(dict(row)) for row in cursor.fetchall()]

    @staticmethod
    def _coupon_values(data: dict, creating: bool) -> dict:
        required = ('code', 'name', 'discount_type', 'discount_value') if creating else ()
        for key in required:
            if data.get(key) in (None, ''):
                raise CouponError('InvalidCoupon', f'{key} is required.')
        values = {}
        if 'code' in data:
            values['code'] = _normalise_code(data['code'])
            values['normalized_code'] = values['code']
        if 'name' in data:
            values['name'] = str(data['name']).strip()
        if 'discount_type' in data:
            values['discount_type'] = str(data['discount_type']).lower()
            if values['discount_type'] not in ('percentage', 'fixed'):
                raise CouponError('InvalidDiscountType', 'discount_type must be percentage or fixed.')
        if 'discount_value' in data:
            values['discount_value'] = _amount(data['discount_value'], 'discount_value', allow_zero=False)
        if values.get('discount_type') == 'percentage' and values.get('discount_value', Decimal('0')) > 100:
            raise CouponError('InvalidDiscountValue', 'A percentage discount cannot exceed 100.')
        simple = ('description', 'campaign_id', 'scope', 'currency', 'minimum_order_amount', 'maximum_discount_amount',
                  'total_usage_limit', 'per_user_usage_limit', 'new_users_only', 'stackable', 'status', 'starts_at', 'expires_at')
        for key in simple:
            if key in data:
                values[key] = data[key]
        if values.get('scope') and values['scope'] not in ('all_apps', 'selected_apps'):
            raise CouponError('InvalidScope', 'scope must be all_apps or selected_apps.')
        if 'currency' in values and values['currency']:
            values['currency'] = str(values['currency']).upper()
        if creating and values.get('discount_type') == 'fixed' and not values.get('currency'):
            raise CouponError('InvalidCurrency', 'Fixed-amount coupons require a currency.')
        for key in ('total_usage_limit', 'per_user_usage_limit'):
            if key in values and values[key] not in (None, ''):
                try:
                    values[key] = int(values[key])
                except (TypeError, ValueError):
                    raise CouponError('InvalidUsageLimit', f'{key} must be a whole number.')
                if values[key] < 1:
                    raise CouponError('InvalidUsageLimit', f'{key} must be at least 1.')
            elif key in values:
                values[key] = None
        for key in ('eligible_product_ids', 'eligible_plan_keys'):
            if key in data:
                if not isinstance(data[key], list) or not all(isinstance(item, str) for item in data[key]):
                    raise CouponError('InvalidEligibility', f'{key} must be a list of strings.')
                values[key] = data[key]
        return values

    @classmethod
    def create_coupon(cls, data: dict, admin_user_id: str) -> dict:
        values = cls._coupon_values(data, creating=True)
        scope = values.get('scope', 'selected_apps')
        app_ids = data.get('app_ids') or []
        if scope == 'selected_apps' and not app_ids:
            raise CouponError('AppScopeRequired', 'Select at least one app, or choose all_apps.')
        cols = list(values) + ['created_by']
        params = [json.dumps(values[key]) if key in ('eligible_product_ids', 'eligible_plan_keys') else values[key] for key in values] + [admin_user_id]
        placeholders = ','.join(['%s::jsonb' if key in ('eligible_product_ids', 'eligible_plan_keys') else '%s' for key in values] + ['%s'])
        with get_db_cursor(commit=True) as cursor:
            cursor.execute(f"INSERT INTO public.coupons ({','.join(cols)}) VALUES ({placeholders}) RETURNING *;", tuple(params))
            coupon = dict(cursor.fetchone())
            if scope == 'selected_apps':
                for app_id in set(app_ids):
                    cursor.execute("INSERT INTO public.coupon_apps (coupon_id, app_id) VALUES (%s,%s);", (coupon['id'], app_id))
            cls._audit(cursor, action='coupon_created', admin_user_id=admin_user_id, coupon_id=coupon['id'], new=coupon)
        return _serialize(coupon)

    @staticmethod
    def list_coupons(filters: dict) -> list[dict]:
        clauses, params = ['1=1'], []
        if filters.get('q'):
            clauses.append('(c.code ILIKE %s OR c.name ILIKE %s)'); params.extend([f"%{filters['q']}%", f"%{filters['q']}%"])
        if filters.get('status'):
            clauses.append('c.status = %s'); params.append(filters['status'])
        if filters.get('campaign_id'):
            clauses.append('c.campaign_id = %s'); params.append(filters['campaign_id'])
        if filters.get('app_id'):
            clauses.append("(c.scope = 'all_apps' OR EXISTS (SELECT 1 FROM public.coupon_apps ca WHERE ca.coupon_id = c.id AND ca.app_id = %s))"); params.append(filters['app_id'])
        with get_db_cursor() as cursor:
            cursor.execute(f"""SELECT c.*, campaign.name AS campaign_name,
                COALESCE((SELECT json_agg(json_build_object('id', a.id, 'app_key', a.app_key, 'display_name', a.display_name))
                  FROM public.coupon_apps ca JOIN public.apps a ON a.id = ca.app_id WHERE ca.coupon_id = c.id), '[]'::json) AS apps
                FROM public.coupons c LEFT JOIN public.coupon_campaigns campaign ON campaign.id = c.campaign_id
                WHERE {' AND '.join(clauses)} ORDER BY c.created_at DESC;""", tuple(params))
            return [_serialize(dict(row)) for row in cursor.fetchall()]

    @classmethod
    def update_coupon(cls, coupon_id: str, data: dict, admin_user_id: str) -> dict:
        values = cls._coupon_values(data, creating=False)
        if not values and 'app_ids' not in data:
            raise CouponError('NoChanges', 'No coupon changes were supplied.')
        with get_db_cursor(commit=True) as cursor:
            cursor.execute('SELECT * FROM public.coupons WHERE id = %s FOR UPDATE;', (coupon_id,))
            row = cursor.fetchone()
            if not row:
                raise CouponError('CouponNotFound', 'Coupon not found.', 404)
            old = dict(row)
            if values:
                sets, params = [], []
                for key, value in values.items():
                    sets.append(f'{key} = %s::jsonb' if key in ('eligible_product_ids', 'eligible_plan_keys') else f'{key} = %s')
                    params.append(json.dumps(value) if key in ('eligible_product_ids', 'eligible_plan_keys') else value)
                sets.append('updated_at = NOW()')
                cursor.execute(f"UPDATE public.coupons SET {', '.join(sets)} WHERE id = %s RETURNING *;", tuple(params + [coupon_id]))
                coupon = dict(cursor.fetchone())
            else:
                coupon = old
            scope = coupon['scope']
            if 'app_ids' in data:
                app_ids = list(set(data['app_ids'] or []))
                if scope == 'selected_apps' and not app_ids:
                    raise CouponError('AppScopeRequired', 'Select at least one app, or choose all_apps.')
                cursor.execute('DELETE FROM public.coupon_apps WHERE coupon_id = %s;', (coupon_id,))
                for app_id in app_ids:
                    cursor.execute('INSERT INTO public.coupon_apps (coupon_id, app_id) VALUES (%s,%s);', (coupon_id, app_id))
            cls._audit(cursor, action='coupon_updated', admin_user_id=admin_user_id, coupon_id=coupon_id, old=old, new=coupon)
        return _serialize(coupon)

    @staticmethod
    def report() -> dict:
        with get_db_cursor() as cursor:
            cursor.execute("""SELECT count(*) AS coupon_count,
                count(*) FILTER (WHERE status = 'active') AS active_coupon_count,
                COALESCE(sum(redemption_count), 0) AS redemption_count FROM public.coupons;""")
            overview = dict(cursor.fetchone())
            cursor.execute("""SELECT a.app_key, a.display_name, count(r.id) AS redemptions,
                COALESCE(sum(r.discount_amount), 0) AS discount_amount
                FROM public.apps a LEFT JOIN public.coupon_redemptions r ON r.app_id = a.id AND r.status = 'redeemed'
                GROUP BY a.id, a.app_key, a.display_name ORDER BY redemptions DESC;""")
            by_app = [dict(row) for row in cursor.fetchall()]
        return _serialize({'overview': overview, 'by_app': by_app})

    @staticmethod
    def reverse_redemption(redemption_id: str, reason: str, admin_user_id: str) -> dict:
        with get_db_cursor(commit=True) as cursor:
            cursor.execute('SELECT * FROM public.coupon_redemptions WHERE id = %s FOR UPDATE;', (redemption_id,))
            row = cursor.fetchone()
            if not row:
                raise CouponError('RedemptionNotFound', 'Redemption not found.', 404)
            redemption = dict(row)
            if redemption['status'] == 'reversed':
                return _serialize(redemption)
            cursor.execute("""UPDATE public.coupon_redemptions SET status = 'reversed', reversed_at = NOW(),
                reversal_reason = %s, reversed_by = %s WHERE id = %s RETURNING *;""", (reason, admin_user_id, redemption_id))
            reversed_row = dict(cursor.fetchone())
            cursor.execute('UPDATE public.coupons SET redemption_count = GREATEST(0, redemption_count - 1), updated_at = NOW() WHERE id = %s;', (redemption['coupon_id'],))
            CouponService._audit(cursor, action='redemption_reversed', admin_user_id=admin_user_id, coupon_id=redemption['coupon_id'], old=redemption, new=reversed_row)
        return _serialize(reversed_row)
