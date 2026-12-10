-- Native GoTrue migrations run in a transaction. Bound DDL lock acquisition so
-- a busy authentication table cannot queue this rollout behind live requests.
set local lock_timeout = '500ms';

-- Authentication owns this contract. A provisioning service can update the small
-- binding tables in the same database transaction as its own membership changes;
-- SAML never reads the provisioning service's schema or calls it over HTTP.
alter table {{ index .Options "Namespace" }}.sso_providers
    add column scim_required boolean not null default false;

create table {{ index .Options "Namespace" }}.sso_scim_connections (
    connection_id uuid primary key,
    sso_provider_id uuid references {{ index .Options "Namespace" }}.sso_providers(id) on delete cascade,
    enabled boolean not null default false,
    updated_at timestamptz not null default now(),
    constraint sso_scim_connections_enabled_provider check (not enabled or sso_provider_id is not null)
);
create index sso_scim_connections_provider_idx
    on {{ index .Options "Namespace" }}.sso_scim_connections(sso_provider_id, enabled, connection_id);

-- No FK to sso_scim_connections: provisioning facts may arrive before an
-- administrator opts a connection into SAML. Facts alone never authorize linking.
create table {{ index .Options "Namespace" }}.sso_scim_users (
    connection_id uuid not null,
    resource_id uuid not null,
    user_id uuid not null references {{ index .Options "Namespace" }}.users(id) on delete cascade,
    -- Bind provisioning to the immutable directory address, not a later Auth-only email change.
    provisioned_email text not null check (provisioned_email <> '' and provisioned_email = lower(btrim(provisioned_email))),
    eligible boolean not null default false,
    updated_at timestamptz not null default now(),
    primary key (connection_id, resource_id),
    unique (connection_id, user_id)
);
create index sso_scim_users_user_idx
    on {{ index .Options "Namespace" }}.sso_scim_users(user_id, eligible, connection_id);

-- Keep the authentication source separate from the large sessions table. The
-- provider UUID deliberately has no FK: deleting a provider must leave a
-- tombstone that refuses refresh, not erase provenance and restore legacy login.
create table {{ index .Options "Namespace" }}.sso_scim_sessions (
    session_id uuid primary key references {{ index .Options "Namespace" }}.sessions(id) on delete cascade,
    sso_provider_id uuid not null
);

alter table {{ index .Options "Namespace" }}.sso_scim_connections enable row level security;
alter table {{ index .Options "Namespace" }}.sso_scim_users enable row level security;
alter table {{ index .Options "Namespace" }}.sso_scim_sessions enable row level security;
revoke all on {{ index .Options "Namespace" }}.sso_scim_connections from public;
revoke all on {{ index .Options "Namespace" }}.sso_scim_users from public;
revoke all on {{ index .Options "Namespace" }}.sso_scim_sessions from public;

create function {{ index .Options "Namespace" }}.appflowy_scim_set_connection(
    p_connection_id uuid, p_sso_provider_id uuid, p_enabled boolean
) returns void language plpgsql security invoker set search_path = pg_catalog as $$
declare
    previous_provider uuid;
begin
    if p_connection_id is null or p_connection_id = '00000000-0000-0000-0000-000000000000'::uuid
       or p_enabled is null or (p_enabled and p_sso_provider_id is null) then
        raise exception using errcode = '22023', message = 'Invalid SCIM SAML connection configuration';
    end if;
    -- Serialize competing edits to this connection without taking a table lock.
    perform pg_advisory_xact_lock(hashtextextended(p_connection_id::text, 620716));
    select sso_provider_id into previous_provider
      from {{ index .Options "Namespace" }}.sso_scim_connections where connection_id = p_connection_id;
    -- SAML holds SHARE on its provider through token issuance. Lock both old and
    -- new providers in a stable order so reassignment also fences the old trust.
    perform id from {{ index .Options "Namespace" }}.sso_providers
      where id = previous_provider or id = p_sso_provider_id order by id for update;
    if p_sso_provider_id is not null and not exists (
        select 1 from {{ index .Options "Namespace" }}.sso_providers where id = p_sso_provider_id
    ) then
        raise exception using errcode = '23503', message = 'SAML provider does not exist';
    end if;
    if p_enabled then
        update {{ index .Options "Namespace" }}.sso_providers
          set scim_required = true where id = p_sso_provider_id;
    end if;
    insert into {{ index .Options "Namespace" }}.sso_scim_connections(connection_id, sso_provider_id, enabled)
      values (p_connection_id, p_sso_provider_id, p_enabled)
      on conflict (connection_id) do update
        set sso_provider_id = excluded.sso_provider_id, enabled = excluded.enabled, updated_at = now();
    -- Deliberately never clear scim_required when disabling the final connection:
    -- removing trust must not silently switch a provisioned provider back to JIT.
end;
$$;

create function {{ index .Options "Namespace" }}.appflowy_scim_set_user_bindings(
    p_connection_id uuid, p_resource_ids uuid[], p_user_ids uuid[], p_provisioned_emails text[], p_eligible boolean[]
) returns void language plpgsql security invoker set search_path = pg_catalog as $$
declare
    expected_count integer;
    affected_count integer;
begin
    if p_connection_id is null or p_connection_id = '00000000-0000-0000-0000-000000000000'::uuid
       or p_resource_ids is null or p_user_ids is null or p_provisioned_emails is null or p_eligible is null
       or coalesce(array_ndims(p_resource_ids), 1) <> 1
       or coalesce(array_ndims(p_user_ids), 1) <> 1
       or coalesce(array_ndims(p_provisioned_emails), 1) <> 1
       or coalesce(array_ndims(p_eligible), 1) <> 1
       or cardinality(p_resource_ids) <> cardinality(p_user_ids)
       or cardinality(p_user_ids) <> cardinality(p_provisioned_emails)
       or cardinality(p_user_ids) <> cardinality(p_eligible)
       or array_position(p_resource_ids, null) is not null
       or array_position(p_user_ids, null) is not null
       or array_position(p_provisioned_emails, null) is not null
       or exists (select 1 from unnest(p_provisioned_emails) as t(email) where btrim(email) = '')
       or array_position(p_eligible, null) is not null
       or '00000000-0000-0000-0000-000000000000'::uuid = any(p_resource_ids)
       or '00000000-0000-0000-0000-000000000000'::uuid = any(p_user_ids) then
        raise exception using errcode = '22023', message = 'Invalid SCIM SAML user binding batch';
    end if;
    expected_count := cardinality(p_user_ids);
    if expected_count = 0 then return; end if;
    if (select count(distinct id) from unnest(p_resource_ids) as t(id)) <> expected_count
       or (select count(distinct id) from unnest(p_user_ids) as t(id)) <> expected_count then
        raise exception using errcode = '22023', message = 'Duplicate SCIM SAML binding in batch';
    end if;
    -- The canonical auth user is the shared fence with SAML linking and repair.
    -- Take all user locks once, in order, before changing any eligibility row.
    perform id from {{ index .Options "Namespace" }}.users
      where id = any(p_user_ids) order by id for update;
    get diagnostics affected_count = row_count;
    if exists (
        select 1 from unnest(p_user_ids, p_eligible) as incoming(user_id, eligible)
        left join {{ index .Options "Namespace" }}.users u on u.id = incoming.user_id
        where incoming.eligible and u.id is null
    ) then
        raise exception using errcode = '23503', message = 'SCIM SAML authentication account does not exist';
    end if;
    if exists (
        select 1 from unnest(p_resource_ids, p_user_ids, p_provisioned_emails) as incoming(resource_id, user_id, provisioned_email)
        join {{ index .Options "Namespace" }}.sso_scim_users saved
          on saved.connection_id = p_connection_id and saved.resource_id = incoming.resource_id
        where saved.user_id <> incoming.user_id
           or saved.provisioned_email <> lower(btrim(incoming.provisioned_email))
    ) then
        raise exception using errcode = '22023', message = 'SCIM SAML resource identity is immutable';
    end if;
    -- A broken legacy application profile can outlive its auth account. Never
    -- block workspace offboarding because that already-missing account cannot be
    -- locked: its FK-owned auth proof is already gone. Activation stays strict.
    expected_count := affected_count;
    insert into {{ index .Options "Namespace" }}.sso_scim_users as saved
      (connection_id, resource_id, user_id, provisioned_email, eligible)
      select p_connection_id, incoming.resource_id, incoming.user_id, lower(btrim(incoming.provisioned_email)), incoming.eligible
        from unnest(p_resource_ids, p_user_ids, p_provisioned_emails, p_eligible) as incoming(resource_id, user_id, provisioned_email, eligible)
        join {{ index .Options "Namespace" }}.users u on u.id = incoming.user_id
      on conflict (connection_id, resource_id) do update
        set eligible = excluded.eligible, updated_at = now()
        where saved.user_id = excluded.user_id and saved.provisioned_email = excluded.provisioned_email;
    get diagnostics affected_count = row_count;
    if affected_count <> expected_count then
        raise exception using errcode = '22023', message = 'SCIM SAML resource identity is immutable';
    end if;
end;
$$;

create function {{ index .Options "Namespace" }}.appflowy_scim_set_user_binding(
    p_connection_id uuid, p_resource_id uuid, p_user_id uuid, p_provisioned_email text, p_eligible boolean
) returns void language sql security invoker set search_path = pg_catalog as $$
    select {{ index .Options "Namespace" }}.appflowy_scim_set_user_bindings(
      p_connection_id, array[p_resource_id], array[p_user_id], array[p_provisioned_email], array[p_eligible]);
$$;

-- Terminal SCIM deletion retires the exact resource proof. Keeping an ineligible
-- row would collide with UNIQUE(connection_id,user_id) when the directory later
-- re-provisions the retained account with a fresh SCIM resource UUID. Provider
-- trust and session provenance remain sticky and cannot restore legacy JIT.
create function {{ index .Options "Namespace" }}.appflowy_scim_delete_user_binding(
    p_connection_id uuid, p_resource_id uuid
) returns void language plpgsql security invoker set search_path = pg_catalog as $$
declare
    canonical_user_id uuid;
begin
    if p_connection_id is null or p_resource_id is null
       or p_connection_id = '00000000-0000-0000-0000-000000000000'::uuid
       or p_resource_id = '00000000-0000-0000-0000-000000000000'::uuid then
        raise exception using errcode = '22023', message = 'Invalid SCIM SAML resource deletion';
    end if;
    select user_id into canonical_user_id from {{ index .Options "Namespace" }}.sso_scim_users
      where connection_id = p_connection_id and resource_id = p_resource_id;
    if not found then return; end if;
    perform id from {{ index .Options "Namespace" }}.users where id = canonical_user_id for update;
    delete from {{ index .Options "Namespace" }}.sso_scim_users
      where connection_id = p_connection_id and resource_id = p_resource_id and user_id = canonical_user_id;
end;
$$;

-- The caller must additionally prove, in its own transaction, that the orphan
-- has no application profile/content. Auth can prove only authentication state.
create function {{ index .Options "Namespace" }}.appflowy_scim_repair_saml_identity(
    p_provider_id uuid, p_canonical_user_id uuid, p_orphan_user_id uuid
) returns void language plpgsql security invoker set search_path = pg_catalog as $$
declare
    canonical {{ index .Options "Namespace" }}.users%rowtype;
    orphan {{ index .Options "Namespace" }}.users%rowtype;
    identity_count integer;
    provider_name text;
    subject_id text;
begin
    if p_provider_id is null or p_canonical_user_id is null or p_orphan_user_id is null
       or p_canonical_user_id = p_orphan_user_id then
        raise exception using errcode = '22023', message = 'Invalid SAML identity repair';
    end if;
    perform id from {{ index .Options "Namespace" }}.sso_providers
      where id = p_provider_id and scim_required and coalesce(disabled, false) = false for share;
    if not found then
        raise exception using errcode = '22023', message = 'SAML identity repair requires an enabled provisioned provider';
    end if;
    perform id from {{ index .Options "Namespace" }}.users
      where id in (p_canonical_user_id, p_orphan_user_id) order by id for update;
    select * into canonical from {{ index .Options "Namespace" }}.users where id = p_canonical_user_id;
    select * into orphan from {{ index .Options "Namespace" }}.users where id = p_orphan_user_id;
    provider_name := 'sso:' || p_provider_id::text;
    -- An interrupted client may retry after the transaction committed. Accept
    -- only the exact durable receipt and moved identity; never repeat a merge.
    if canonical.id is not null and orphan.id is not null
       and orphan.deleted_at is not null and orphan.banned_until = 'infinity'::timestamptz
       and orphan.raw_app_meta_data @> jsonb_build_object('appflowy_identity_retired', true,
         'appflowy_identity_repair', jsonb_build_object('provider_id', p_provider_id::text,
           'canonical_user_id', p_canonical_user_id::text))
       and not exists (select 1 from {{ index .Options "Namespace" }}.identities where user_id = orphan.id)
       and exists (select 1 from {{ index .Options "Namespace" }}.identities where user_id = canonical.id
         and provider = provider_name
         and provider_id = orphan.raw_app_meta_data->'appflowy_identity_repair'->>'subject') then
        return;
    end if;
    if canonical.id is null or orphan.id is null
       or canonical.deleted_at is not null or orphan.deleted_at is not null
       or canonical.email is null or btrim(canonical.email) = ''
       or canonical.email_confirmed_at is null or orphan.email_confirmed_at is null
       or lower(canonical.email) is distinct from lower(orphan.email)
       or canonical.aud is distinct from orphan.aud
       or canonical.instance_id is distinct from orphan.instance_id
       or canonical.banned_until > now() or orphan.banned_until > now()
       or coalesce(canonical.is_super_admin, false) or coalesce(orphan.is_super_admin, false)
       or canonical.role in ('admin', 'service_role', 'supabase_admin')
       or orphan.role in ('admin', 'service_role', 'supabase_admin')
       or coalesce((canonical.raw_app_meta_data->>'is_system_admin')::boolean, false)
       or coalesce((orphan.raw_app_meta_data->>'is_system_admin')::boolean, false)
       or not orphan.is_sso_user or coalesce(orphan.encrypted_password, '') <> ''
       or coalesce(orphan.phone, '') <> ''
       or not exists (
         select 1 from {{ index .Options "Namespace" }}.sso_scim_users u
         join {{ index .Options "Namespace" }}.sso_scim_connections c using (connection_id)
         where u.user_id = canonical.id and u.eligible and c.enabled and c.sso_provider_id = p_provider_id
           and u.provisioned_email = lower(btrim(canonical.email))
       )
       or exists (select 1 from {{ index .Options "Namespace" }}.sso_scim_users where user_id = orphan.id)
       or exists (select 1 from {{ index .Options "Namespace" }}.mfa_factors where user_id = orphan.id)
       or exists (select 1 from {{ index .Options "Namespace" }}.webauthn_credentials where user_id = orphan.id) then
        raise exception using errcode = '22023', message = 'SAML identity repair account state is unsafe';
    end if;
    select count(*) into identity_count from {{ index .Options "Namespace" }}.identities where user_id = orphan.id;
    if identity_count <> 1
       or not exists (select 1 from {{ index .Options "Namespace" }}.identities
          where user_id = orphan.id and provider = provider_name)
       or exists (select 1 from {{ index .Options "Namespace" }}.identities
          where user_id = canonical.id and provider = provider_name) then
        raise exception using errcode = '22023', message = 'SAML identity repair has conflicting identities';
    end if;
    select provider_id into subject_id from {{ index .Options "Namespace" }}.identities
      where user_id = orphan.id and provider = provider_name;
    update {{ index .Options "Namespace" }}.identities
      set user_id = canonical.id, updated_at = now()
      where user_id = orphan.id and provider = provider_name;
    update {{ index .Options "Namespace" }}.users
      set raw_app_meta_data = (case when jsonb_typeof(raw_app_meta_data) = 'object' then raw_app_meta_data else '{}'::jsonb end) || jsonb_build_object(
        'providers', (select jsonb_agg(distinct provider) from {{ index .Options "Namespace" }}.identities where user_id = canonical.id)
      ), updated_at = now() where id = canonical.id;
    delete from {{ index .Options "Namespace" }}.refresh_tokens where user_id = orphan.id::text;
    delete from {{ index .Options "Namespace" }}.sessions where user_id = orphan.id;
    delete from {{ index .Options "Namespace" }}.flow_state where user_id = orphan.id;
    delete from {{ index .Options "Namespace" }}.one_time_tokens where user_id = orphan.id;
    update {{ index .Options "Namespace" }}.users
      set deleted_at = now(), banned_until = 'infinity', updated_at = now(),
          raw_app_meta_data = (case when jsonb_typeof(raw_app_meta_data) = 'object' then raw_app_meta_data else '{}'::jsonb end) || jsonb_build_object(
            'providers', '[]'::jsonb, 'appflowy_identity_retired', true,
            'appflowy_identity_repair', jsonb_build_object('provider_id', p_provider_id::text,
              'canonical_user_id', p_canonical_user_id::text, 'subject', subject_id))
      where id = orphan.id;
end;
$$;

revoke execute on function {{ index .Options "Namespace" }}.appflowy_scim_set_connection(uuid,uuid,boolean) from public;
revoke execute on function {{ index .Options "Namespace" }}.appflowy_scim_set_user_bindings(uuid,uuid[],uuid[],text[],boolean[]) from public;
revoke execute on function {{ index .Options "Namespace" }}.appflowy_scim_set_user_binding(uuid,uuid,uuid,text,boolean) from public;
revoke execute on function {{ index .Options "Namespace" }}.appflowy_scim_repair_saml_identity(uuid,uuid,uuid) from public;

revoke execute on function {{ index .Options "Namespace" }}.appflowy_scim_delete_user_binding(uuid,uuid) from public;
