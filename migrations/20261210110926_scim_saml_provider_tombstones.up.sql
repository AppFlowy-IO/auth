-- Preserve the previous migration's bytes. This follow-up changes no users or
-- sessions and bounds trigger installation on the small provider table.
set local lock_timeout = '500ms';

-- A missing provider alone does not imply SCIM revocation: ordinary SAML
-- sessions have historically survived provider deletion. Remember only deleted
-- managed providers, including ones whose last connection was already removed.
-- No provider FK or expiry: deletion must not erase this authentication policy.
create table {{ index .Options "Namespace" }}.sso_scim_provider_tombstones (
    sso_provider_id uuid primary key
);
alter table {{ index .Options "Namespace" }}.sso_scim_provider_tombstones enable row level security;
revoke all on {{ index .Options "Namespace" }}.sso_scim_provider_tombstones from public;

create function {{ index .Options "Namespace" }}.appflowy_scim_preserve_deleted_provider()
returns trigger language plpgsql security invoker set search_path = pg_catalog as $$
begin
    if old.scim_required then
        insert into {{ index .Options "Namespace" }}.sso_scim_provider_tombstones(sso_provider_id)
            values (old.id) on conflict (sso_provider_id) do nothing;
    end if;
    return old;
end;
$$;
revoke all on function {{ index .Options "Namespace" }}.appflowy_scim_preserve_deleted_provider() from public;

-- DELETE holds the provider's row lock against refresh and connection opt-in.
-- The tombstone commits or rolls back atomically with the provider deletion.
create trigger scim_preserve_deleted_provider
    before delete on {{ index .Options "Namespace" }}.sso_providers
    for each row execute function {{ index .Options "Namespace" }}.appflowy_scim_preserve_deleted_provider();
