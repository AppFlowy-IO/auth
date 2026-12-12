-- This is a separate operation from ordinary binding refresh. The caller must
-- update its directory resources and profile in this same transaction. A
-- regular profile edit or a stale projection cannot rewrite a SAML proof.
create function {{ index .Options "Namespace" }}.appflowy_scim_rename_email(
    p_user uuid, p_writer uuid, p_resources uuid[], p_role text, p_old text, p_new text
) returns void language plpgsql security invoker set search_path = pg_catalog as $$
declare
    affected integer;
begin
    if p_new is null or p_old is null or p_new = p_old
       or p_new <> lower(btrim(p_new)) or octet_length(p_new) > 254
       or p_new !~ '^[^@[:space:]]+@[^@[:space:]]+$'
       or coalesce(cardinality(p_resources), 0) not between 1 and 64
       or array_position(p_resources, null) is not null
       or p_role is null or p_role in ('admin', 'service_role', 'supabase_admin') then
        raise exception using errcode = '22023', message = 'Invalid SCIM email change';
    end if;

    -- Same canonical account lock as SAML linking and offboarding. Cloud
    -- already holds workspace locks, so fail fast on the reverse lock order.
    perform 1 from {{ index .Options "Namespace" }}.users u
        where u.id = p_user and u.instance_id = '00000000-0000-0000-0000-000000000000'::uuid
          and lower(u.email) = p_old and u.role = p_role
          and not coalesce(u.is_super_admin, false)
          and not coalesce((u.raw_app_meta_data->>'is_system_admin')::boolean, false)
          and not u.is_anonymous and not u.is_sso_user
          and u.deleted_at is null and u.email_confirmed_at is not null
          and coalesce(u.email_change, '') = ''
          and (u.banned_until is null or u.banned_until <= now())
        for update nowait;
    if not found then
        raise exception using errcode = '22023', message = 'SCIM account not eligible for email change';
    end if;

    -- The writer must be active. No proof may be silently left on the old
    -- address or moved for another authority that the caller did not check.
    if not exists (
        select from {{ index .Options "Namespace" }}.sso_scim_users
        where user_id = p_user and connection_id = p_writer and eligible
    ) or exists (
        select from {{ index .Options "Namespace" }}.sso_scim_users
        where user_id = p_user and (provisioned_email <> p_old or resource_id <> all(p_resources))
    ) then
        raise exception using errcode = '22023', message = 'SCIM email change requires matching bindings';
    end if;

    if exists (select from {{ index .Options "Namespace" }}.users
               where instance_id = '00000000-0000-0000-0000-000000000000'::uuid
                 and lower(email) in (p_old, p_new) and id <> p_user)
       or exists (select from {{ index .Options "Namespace" }}.identities
                  where email in (p_old, p_new) and user_id <> p_user) then
        raise exception using errcode = '23505', message = 'SCIM email already in use';
    end if;

    -- Never edit an external provider's subject or claims. Reject independent
    -- login methods that would continue to identify this account by the old address.
    if exists (select from {{ index .Options "Namespace" }}.identities i
               where i.user_id = p_user and (i.provider <> 'email' or i.provider_id <> p_user::text)
                 and not exists (
                     select from {{ index .Options "Namespace" }}.sso_scim_connections c
                     join {{ index .Options "Namespace" }}.sso_scim_users b using (connection_id)
                     where b.user_id = p_user and c.enabled
                       and i.provider = 'sso:' || c.sso_provider_id::text)) then
        raise exception using errcode = '22023', message = 'SCIM account has an independent identity';
    end if;
    update {{ index .Options "Namespace" }}.identities
       set identity_data = jsonb_set(identity_data, '{email}', to_jsonb(p_new)), updated_at = now()
     where user_id = p_user and provider = 'email' and provider_id = p_user::text and email = p_old;
    if not found then
        raise exception using errcode = '22023', message = 'SCIM email identity is inconsistent';
    end if;

    update {{ index .Options "Namespace" }}.sso_scim_users
       set provisioned_email = p_new, updated_at = now() where user_id = p_user;
    get diagnostics affected = row_count;
    if affected <> cardinality(p_resources) then
        raise exception using errcode = '22023', message = 'SCIM binding set changed';
    end if;

    update {{ index .Options "Namespace" }}.users
       set email = p_new, updated_at = now(),
           raw_user_meta_data = case when lower(raw_user_meta_data->>'email') = p_old
               then jsonb_set(raw_user_meta_data, '{email}', to_jsonb(p_new)) else raw_user_meta_data end,
           confirmation_token = '', recovery_token = '', reauthentication_token = '',
           email_change_token_current = '', email_change_token_new = '',
           email_change_confirm_status = 0, email_change_sent_at = null
     where id = p_user;
    -- A link issued to the former mailbox must not authorize a later change.
    delete from {{ index .Options "Namespace" }}.refresh_tokens where user_id = p_user::text;
    delete from {{ index .Options "Namespace" }}.flow_state where user_id = p_user;
    delete from {{ index .Options "Namespace" }}.one_time_tokens where user_id = p_user;
    delete from {{ index .Options "Namespace" }}.sessions where user_id = p_user;
end;
$$;

revoke execute on function {{ index .Options "Namespace" }}.appflowy_scim_rename_email(
    uuid, uuid, uuid[], text, text, text) from public;
