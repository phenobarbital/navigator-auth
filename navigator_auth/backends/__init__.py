"""Navigator.

Authentication Backends.
"""

from .noauth import NoAuth
from .basic import BasicAuth
from .django import DjangoAuth
from .troc import TrocToken
from .token import TokenAuth
from .api import APIKeyAuth
from .entra_resource import EntraResourceAuth
from .google import GoogleAuth
from .okta import OktaAuth
from .adfs import ADFSAuth
from .azure import AzureAuth
from .github import GithubAuth
from .odoo import OdooAuth
from .oauth2 import Oauth2Provider
from .exchange import TokenExchangeAuth
from .passkey import PasskeyAuth
from .saml import (
    AbstractSAMLBackend,
    AbstractSAMLIdentityProvider,
    SAMLAuth,
    SAMLIdentityProvider,
)

__all__ = (
    "NoAuth",
    "BasicAuth",
    "DjangoAuth",
    "TrocToken",
    "TokenAuth",
    "APIKeyAuth",
    "EntraResourceAuth",
    "GoogleAuth",
    "OktaAuth",
    "ADFSAuth",
    "AzureAuth",
    "GithubAuth",
    "OdooAuth",
    "Oauth2Provider",
    "SAMLAuth",
    "AbstractSAMLBackend",
    "AbstractSAMLIdentityProvider",
    "SAMLIdentityProvider",
    "TokenExchangeAuth",
    "PasskeyAuth",
)
