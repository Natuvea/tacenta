# 0175: Tenants are created through the gateway

Status: accepted, 2026-12-28. Built.

## Decision

The account service refuses `SignUpTenant` unless the server is started with
`TACENTA_TENANT_SIGNUP=open` (`Config::open_tenant_signup`). It refuses by
closing the connection, as it does for a request it does not know. The
gateway's `POST /v1/tenants` is how a tenant is created.

The gateway shares accounts with the server only through PostgreSQL. A gateway
without it refuses tenants and API keys (`503`, `no_shared_accounts`): a tenant
it made would exist only in its own memory, with a key the server refuses. So a
server that keeps its accounts in its own snapshot has no way to create a
tenant, except `TACENTA_TENANT_SIGNUP=open`; the tenants it has go on working.

## Considered

- **A cap on tenants created per hour at the account service**, as decision
  0168 does for users. The service sees no usable address, so one cap would be
  shared by everybody, and a script could use it up.
- **Taking the request out of the protocol.** The tests, the harness and the
  local development server start from an empty server with it.
- **A new answer that says "closed".** No released client sends this request,
  so nobody would read it.

## Why

Tenant signup is limited by address at the gateway (decision 0046), so the
gateway is the one place that serves it. Each tenant brings its own allowance
of users (decision 0168).

## What would reopen this

A client or an operator's tool that has to create tenants without the gateway,
or an operator who runs a server for users without PostgreSQL.

## Evidence

`tacenta-server/tests/tenant_signup.rs`: refused by default, with the other
requests still answered, and served when opened.
`tacenta-gateway/tests/no_shared_accounts.rs`: the gateway's own program,
without a database, creates no tenant and no key.
