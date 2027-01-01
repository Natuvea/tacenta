-- Decision 0177: a person can delete their account.
-- A deleted username is kept so that nobody can take it and be mistaken for
-- the person who had it, with a hash of each of its devices' public keys so
-- that those devices alone can be told the account is gone. No time is kept.
create table if not exists retired_names (
    tenant_id   text    not null references tenants (id) on delete cascade,
    username    text    not null,
    device_keys bytea[] not null default '{}',
    primary key (tenant_id, username)
);
-- A deletion asked for on the web page, waiting for its day. Opening the app
-- marks it stopped; the row then stays until the app has shown the notice.
create table if not exists deletion_requests (
    tenant_id text    not null,
    username  text    not null,
    due       date    not null,
    stopped   boolean not null default false,
    primary key (tenant_id, username),
    foreign key (tenant_id, username)
        references users (tenant_id, username)
        on delete cascade
);
-- Whether the account's app has ever said that a person opened it. Until it
-- has, any connection by the phone stops a waiting request.
alter table users add column if not exists says_opened boolean not null default false;
