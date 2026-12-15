-- The hourly cap on a tenant's new users (decision 0168) counts the tenant's
-- users created in the last hour; index the columns it filters on.
create index if not exists users_tenant_created_idx on users (tenant_id, created_at);
