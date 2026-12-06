"""Credential notices: a provider's upstream refused Histarium's credential during a session.

The model proxy reports one over the RPC when the upstream answers 401 to a forwarded request, or when a
ChatGPT refresh is refused (``sandbox_facing/model_proxy.py``); the operator process's status check records one when
it finds the credential refused and clears it when the credential works again, and a successful sign-in
clears it (``signin/``). The UI marks every live session of that provider's harness ("OpenAI sign-in
expired: sign in again"), and clicking the notice opens the sign-in dialog. This is a system state, never a
security event. Kept in the operator's store (``settings``, key ``credential_notice:<provider>``), and the live
stream sends it (``operator_app/live.py``).
"""

from __future__ import annotations

from shared_data.common import ModelProvider
from shared_data.operator_api import CredentialNotice, ProviderCredential

from .clock import utc_now
from .store import Store

PREFIX = "credential_notice:"


def record_notice(store: Store, provider: ModelProvider, credential: ProviderCredential) -> None:
    notice = CredentialNotice(provider=provider, credential=credential, reported_at=utc_now())
    store.set_setting(PREFIX + provider.value, notice.model_dump_json())


def clear_notice(store: Store, provider: ModelProvider) -> None:
    store.delete_setting(PREFIX + provider.value)


def list_notices(store: Store) -> tuple[CredentialNotice, ...]:
    notices = []
    for provider in ModelProvider:
        raw = store.get_setting(PREFIX + provider.value)
        if raw is None:
            continue
        notices.append(CredentialNotice.model_validate_json(raw))
    return tuple(notices)
