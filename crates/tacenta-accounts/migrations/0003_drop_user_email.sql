-- Users no longer sign up with an email — only tenants do. Drop the users.email
-- column; this also drops the per-tenant email uniqueness constraint
-- (users_tenant_email_key), which depended on it. Users remain unique by
-- (tenant_id, username), the primary key. Pre-alpha, no data migration needed.
alter table users drop column if exists email;
