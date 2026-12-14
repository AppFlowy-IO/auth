-- PKCE exchanges may run on another instance after the relay state has
-- been consumed. Pre-upgrade codes and IdPs without a session limit stay null.
set local lock_timeout = '500ms';

alter table {{ index .Options "Namespace" }}.flow_state
    add column saml_session_not_after timestamptz;
