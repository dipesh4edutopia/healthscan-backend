-- Centralized coupons for the existing shared apps/users/RBAC schema.
-- Run once in Supabase SQL Editor after reviewing for your environment.

CREATE TABLE IF NOT EXISTS public.coupon_campaigns (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  description text,
  status text NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft', 'active', 'paused', 'archived')),
  starts_at timestamptz,
  ends_at timestamptz,
  created_by uuid REFERENCES public.users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT coupon_campaigns_name_unique UNIQUE (name),
  CONSTRAINT coupon_campaign_dates_valid CHECK (ends_at IS NULL OR starts_at IS NULL OR ends_at > starts_at)
);

CREATE TABLE IF NOT EXISTS public.coupons (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campaign_id uuid REFERENCES public.coupon_campaigns(id) ON DELETE SET NULL,
  code text NOT NULL,
  normalized_code text NOT NULL,
  name text NOT NULL,
  description text,
  scope text NOT NULL DEFAULT 'selected_apps' CHECK (scope IN ('all_apps', 'selected_apps')),
  discount_type text NOT NULL CHECK (discount_type IN ('percentage', 'fixed')),
  discount_value numeric(12,2) NOT NULL CHECK (discount_value > 0),
  currency text,
  minimum_order_amount numeric(12,2) NOT NULL DEFAULT 0 CHECK (minimum_order_amount >= 0),
  maximum_discount_amount numeric(12,2) CHECK (maximum_discount_amount IS NULL OR maximum_discount_amount > 0),
  total_usage_limit integer CHECK (total_usage_limit IS NULL OR total_usage_limit > 0),
  per_user_usage_limit integer CHECK (per_user_usage_limit IS NULL OR per_user_usage_limit > 0),
  redemption_count integer NOT NULL DEFAULT 0 CHECK (redemption_count >= 0),
  new_users_only boolean NOT NULL DEFAULT false,
  stackable boolean NOT NULL DEFAULT false,
  eligible_product_ids jsonb NOT NULL DEFAULT '[]'::jsonb,
  eligible_plan_keys jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft', 'active', 'paused', 'expired', 'exhausted', 'archived')),
  starts_at timestamptz,
  expires_at timestamptz,
  created_by uuid REFERENCES public.users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT coupons_normalized_code_unique UNIQUE (normalized_code),
  CONSTRAINT coupon_dates_valid CHECK (expires_at IS NULL OR starts_at IS NULL OR expires_at > starts_at),
  CONSTRAINT percentage_coupon_valid CHECK (discount_type <> 'percentage' OR discount_value <= 100),
  CONSTRAINT fixed_coupon_currency_required CHECK (discount_type <> 'fixed' OR currency IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS public.coupon_apps (
  coupon_id uuid NOT NULL REFERENCES public.coupons(id) ON DELETE CASCADE,
  app_id uuid NOT NULL REFERENCES public.apps(id) ON DELETE CASCADE,
  PRIMARY KEY (coupon_id, app_id)
);

CREATE TABLE IF NOT EXISTS public.coupon_redemptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  coupon_id uuid NOT NULL REFERENCES public.coupons(id),
  app_id uuid NOT NULL REFERENCES public.apps(id),
  user_id uuid NOT NULL REFERENCES public.users(id),
  order_id text NOT NULL,
  idempotency_key text NOT NULL,
  cart_amount numeric(12,2) NOT NULL CHECK (cart_amount >= 0),
  discount_amount numeric(12,2) NOT NULL CHECK (discount_amount >= 0),
  currency text NOT NULL,
  product_id text,
  plan_key text,
  status text NOT NULL DEFAULT 'redeemed' CHECK (status IN ('redeemed', 'reversed')),
  redeemed_at timestamptz NOT NULL DEFAULT now(),
  reversed_at timestamptz,
  reversal_reason text,
  reversed_by uuid REFERENCES public.users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT coupon_redemptions_order_unique UNIQUE (coupon_id, app_id, order_id),
  CONSTRAINT coupon_redemptions_idempotency_unique UNIQUE (app_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS coupons_active_lookup_idx
  ON public.coupons (normalized_code, status, starts_at, expires_at);
CREATE INDEX IF NOT EXISTS coupon_redemptions_coupon_user_idx
  ON public.coupon_redemptions (coupon_id, user_id, status);
CREATE INDEX IF NOT EXISTS coupon_redemptions_app_order_idx
  ON public.coupon_redemptions (app_id, order_id);

CREATE TABLE IF NOT EXISTS public.coupon_audit_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  coupon_id uuid REFERENCES public.coupons(id) ON DELETE SET NULL,
  campaign_id uuid REFERENCES public.coupon_campaigns(id) ON DELETE SET NULL,
  admin_user_id uuid REFERENCES public.users(id),
  action text NOT NULL,
  old_values jsonb,
  new_values jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS coupon_audit_logs_coupon_idx ON public.coupon_audit_logs (coupon_id, created_at DESC);
