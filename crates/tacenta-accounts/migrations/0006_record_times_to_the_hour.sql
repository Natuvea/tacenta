-- Decision 0172: the account records keep no time finer than the hour,
-- except the last hour's sign-up times, which the hourly cap (decision 0168)
-- needs, kept with no name column, deleted after the hour and left out of
-- backups.
-- A session's creation time was never read; drop it. Its expiry is rounded
-- up to the hour, and a user's creation down to it. Tenants and keys keep
-- their times: they are an organisation's, not a person's.
create table if not exists user_signups (
    tenant_id text        not null references tenants (id) on delete cascade,
    at        timestamptz not null
);
create index if not exists user_signups_tenant_at_idx on user_signups (tenant_id, at);
create index if not exists user_signups_at_idx on user_signups (at);
insert into user_signups (tenant_id, at)
    select tenant_id, created_at from users
     where created_at > now() - interval '1 hour' and created_at <= now();
drop index if exists users_tenant_created_idx;
alter table sessions drop column if exists created_at;
update sessions
   set expires_at = to_timestamp(ceil(extract(epoch from expires_at) / 3600) * 3600);
update users
   set created_at = to_timestamp(floor(extract(epoch from created_at) / 3600) * 3600);
