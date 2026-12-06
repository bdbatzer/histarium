"""The upstream credentials the model proxy injects, with the control plane's own sign-ins loaded live.

``static``: the operator-installed API keys (``providers.load_upstream_credentials``), read at start.
``anthropic``, ``chatgpt`` and ``google``: the Claude sign-in, the ChatGPT login and the Google sign-in
(``anthropic_login.py``, ``chatgpt_login.py``, ``google_login.py``) in ``<shared_dir>/credentials/``. Only the
operator process writes them (after a sign-in, and for every ChatGPT or Google refresh: this process asks for one
over the RPC, ``refresh`` and ``refresh_google``, and never writes); the
proxy reads them from its read-only mount and accepts only files owned by the operator's uid (``owner_uid``).
``poll()`` compares each file's signature (inode, mtime, size, ctime) on every use and reloads a changed one at
once: a new sign-in is used, and covered by the credential tripwire (``context.PolicyCache`` calls ``poll()``
before every scan), from the first request after the file is renamed into place, without a restart.

At start an unsafe login file, or a login next to an API key for the same provider, stops the process
(``CredentialError``). Later, a login file that turns unsafe is dropped (requests for it get 503) and the
reason is logged without any value.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping

import aiohttp
from shared_data.common import ModelProvider

from ..anthropic_login import AnthropicLogin, AnthropicLoginError, read_anthropic_login
from ..chatgpt_login import ChatGptAccessReader, ChatGptLoginError, RemoteRefresh, read_access_file
from ..config import ControlPlaneConfig
from ..google_login import GoogleAccessReader, GoogleLoginError
from ..google_login import read_access_file as read_google_access
from ..login_files import signature
from ..providers import CredentialError, UpstreamCredential

logger = logging.getLogger(__name__)

_UNSET = ("unset",)


class LiveCredentials:
    def __init__(
        self,
        config: ControlPlaneConfig,
        static: Mapping[ModelProvider, UpstreamCredential],
        *,
        http: aiohttp.ClientSession,
        owner_uid: int,
        refresh: RemoteRefresh,
        refresh_google: RemoteRefresh,
    ) -> None:
        self._config = config
        self._http = http
        self._owner = owner_uid
        self._refresh = refresh
        self._refresh_google = refresh_google
        self.static = dict(static)
        self.anthropic: AnthropicLogin | None = None
        self.chatgpt: ChatGptAccessReader | None = None
        self.google: GoogleAccessReader | None = None
        self._signatures: dict[str, object] = {"anthropic": _UNSET, "chatgpt": _UNSET, "google": _UNSET}
        self._changes = 0
        self._starting = True
        self.poll()
        self._starting = False
        if self.anthropic is not None and ModelProvider.ANTHROPIC in self.static:
            raise CredentialError("both anthropic.env and a Claude sign-in are configured; remove one of them")
        if self.chatgpt is not None and ModelProvider.OPENAI in self.static:
            raise CredentialError("both openai.env and a ChatGPT login are configured for OpenAI; remove one of them")

    @property
    def generation(self) -> int:
        """Changes whenever any credential value may have changed (a reload, a ChatGPT or Google refresh)."""
        return (self._changes + (self.chatgpt.generation if self.chatgpt is not None else 0)
                + (self.google.generation if self.google is not None else 0))  # fmt: skip

    def poll(self) -> None:
        """Reload a login file whose signature changed since the last look."""
        anthropic_sig = signature(self._config.anthropic_login_path)
        if anthropic_sig != self._signatures["anthropic"]:
            self._signatures["anthropic"] = anthropic_sig
            self._changes += 1
            self.anthropic = self._load(self._load_anthropic)
        chatgpt_sig = signature(self._config.chatgpt_access_path)
        if chatgpt_sig != self._signatures["chatgpt"]:
            self._signatures["chatgpt"] = chatgpt_sig
            self._changes += 1
            self._load(self._load_chatgpt)
        google_sig = signature(self._config.google_access_path)
        if google_sig != self._signatures["google"]:
            self._signatures["google"] = google_sig
            self._changes += 1
            self._load(self._load_google)

    def _load[T](self, loader: Callable[[], T]) -> T | None:
        try:
            return loader()
        except FileNotFoundError:
            return None
        except (AnthropicLoginError, ChatGptLoginError, GoogleLoginError) as exc:
            if self._starting:
                raise
            logger.error("sign-in file unusable, not used: %s", exc)
            return None

    def _load_anthropic(self) -> AnthropicLogin:
        login = read_anthropic_login(self._config.anthropic_login_path, owner_uid=self._owner)
        logger.info("Claude sign-in loaded")
        return login

    def _load_chatgpt(self) -> None:
        path = self._config.chatgpt_access_path
        try:
            access = read_access_file(path, owner_uid=self._owner)
        except BaseException:
            self.chatgpt = None
            raise
        if self.chatgpt is None:
            self.chatgpt = ChatGptAccessReader(path, self._config.chatgpt, owner_uid=self._owner, remote=self._refresh)
            logger.info("ChatGPT login loaded")
        else:
            self.chatgpt.adopt(access)

    def _load_google(self) -> None:
        path = self._config.google_access_path
        try:
            access = read_google_access(path, owner_uid=self._owner)
        except BaseException:
            self.google = None
            raise
        if self.google is None:
            self.google = GoogleAccessReader(path, self._config.google_login, owner_uid=self._owner,
                                             remote=self._refresh_google)  # fmt: skip
            logger.info("Google sign-in loaded")
        else:
            self.google.adopt(access)

    def get(self, provider: ModelProvider) -> UpstreamCredential | None:
        """The API key or Claude sign-in for *provider* (None for OpenAI with a ChatGPT login: ``chatgpt_for``)."""
        credential = self.static.get(provider)
        if credential is None and provider is ModelProvider.ANTHROPIC and self.anthropic is not None:
            credential = UpstreamCredential(ModelProvider.ANTHROPIC, "oauth", self.anthropic.access_token)
        return credential

    def chatgpt_for(self, provider: ModelProvider) -> ChatGptAccessReader | None:
        if provider is ModelProvider.OPENAI and provider not in self.static:
            return self.chatgpt
        return None

    def google_for(self, provider: ModelProvider) -> GoogleAccessReader | None:
        """The Google sign-in, Google's only credential (``providers.SIGN_IN_ONLY``)."""
        return self.google if provider is ModelProvider.GOOGLE else None

    def secret_values(self) -> tuple[tuple[ModelProvider, str], ...]:
        """Every credential value the control plane holds now (for the tripwire)."""
        values = [(c.provider, c.value) for c in self.static.values() if c.value]
        if self.anthropic is not None:
            values.append((ModelProvider.ANTHROPIC, self.anthropic.access_token))
        if self.chatgpt is not None:
            values.extend((ModelProvider.OPENAI, v) for v in self.chatgpt.current.secret_values())
        if self.google is not None:
            values.extend((ModelProvider.GOOGLE, v) for v in self.google.current.secret_values())
        return tuple(values)

