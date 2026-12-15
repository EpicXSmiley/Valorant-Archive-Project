"""VALORANT 1.08 local Riot Client compatibility research server (phase 1).

Loopback only. No connections to Riot; no real accounts; no Vanguard modifications.
Emulates local control-plane endpoints and probes WAMP-over-WebSocket.
Does not provide real Riot authentication, entitlements, or matchmaking.
RSO userinfo is a local-only synthetic fixture for protocol research.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
from pathlib import Path
import re
import socket
import ssl
import struct
import uuid
import sys
import threading
from typing import Any
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / 'logs'
CERT_DIR = BASE / 'local-cert' / 'v07'
CRL_PORT = 8889
SETTINGS_FILE = BASE / 'settings.json'
BACKEND_VERSION = '4.8'
CONFIG_KEYS_FILE = BASE / 'config-keys.txt'
# v4.6: game-service listener. Riot Client remoting (8888) uses Basic auth;
# the config service and the SERVICEURL_* game services do not. They get
# their own loopback port so a config GET is never rejected with 401.
DEFAULT_SERVICE_PORT = 8890
# v4.8: dedicated config-endpoint listener. The 1.08 binary validates
# -config-endpoint: it must StartsWith("https://shared.") and
# EndsWith(".a.pvp.net"), and it cannot carry a port (the suffix check
# rejects "...:8890"). So the config fetch is https://<host>/v1/config/na
# on port 443. We bind a loopback alias (127.0.0.2:443) to that host and
# serve the same Collapsed config there. Real *.a.pvp.net is Riot's; only
# this one invented sub-name is redirected, via the launcher's hosts entry.
# The backend TLS leaf is widened to cover this host + 127.0.0.2 so the
# single v07 CA in combined-trust.pem (SSL_CERT_FILE) validates all of
# 8888 / 8890 / the config host with no extra trust chain.
CONFIG_ENDPOINT_HOST = 'shared.valarchive.a.pvp.net'
CONFIG_ENDPOINT_IP = '127.0.0.2'
CONFIG_ENDPOINT_PORT = 443
CONFIG_PATH_RE = re.compile(r'^/v1/config/([A-Za-z0-9_-]{1,64})$')
# Service-URL keys for the config "Collapsed" map. SERVICEURL_SESSION and
# SERVICEURL_CONTENT are confirmed strings in the 1.08 executable; the rest
# follow the same naming and match the services the Nov 11 run contacted
# after its config 200. Replace with the exact list from Find-ConfigKeys.ps1
# (writes config-keys.txt, which this backend loads automatically).
DEFAULT_CONFIG_SERVICE_KEYS = (
    'SERVICEURL_SESSION', 'SERVICEURL_CONTENT', 'SERVICEURL_COREGAME',
    'SERVICEURL_PREGAME', 'SERVICEURL_PARTY', 'SERVICEURL_MATCHMAKING',
    'SERVICEURL_MMR', 'SERVICEURL_NAME', 'SERVICEURL_LOGINQUEUE',
    'SERVICEURL_CONTRACT_DEFINITIONS', 'SERVICEURL_CONTRACTS',
    'SERVICEURL_STORE', 'SERVICEURL_PERSONALIZATION', 'SERVICEURL_LATENCY',
    'SERVICEURL_MATCHDETAILS', 'SERVICEURL_MATCHHISTORY',
    'SERVICEURL_PLAYERFEEDBACK', 'SERVICEURL_ACCOUNT_XP',
)
DEFAULT_SETTINGS = {
    'listen_host': '127.0.0.1',
    'listen_port': 8888,
    'service_port': DEFAULT_SERVICE_PORT,
    'local_username': 'riot',
    'local_token': 'localtest',
    # Experimental 1.08 locale schema probe. An existing settings.json can omit this.
    'locale_fixture': 'array',
    # Riot Client PluginManagerResource.state has two documented enum values:
    # NotReady and PluginsInitialized. Running was incorrect and caused
    # 1.08 to poll this endpoint without advancing.
    'plugin_manager_status': {'state': 'PluginsInitialized'},
    # Verified 1.08 version from the user's original executable log.
    # Riot *Client* version fields are placeholders until captured from a 2020 Riot Client.
    'build_info': {
        'branch': 'release-01.08',
        'branchFull': 'release-01.08',
        'codeBuildId': 471230,
        'contentBuildId': 471230,
        'gameBranch': 'release-01.08',
        'gameBranchFull': 'release-01.08',
        'gameDataBuildId': 471230,
        'version': 'release-01.08-10-471230',
    },
}

LOG = logging.getLogger('valorant108.backend')
LOG_LOCK = threading.Lock()
UUID_RE = re.compile(r'(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$')


def load_settings(path: Path = SETTINGS_FILE) -> dict[str, Any]:
    # Persist once for editable startup configuration.
    if not path.exists():
        path.write_text(json.dumps(DEFAULT_SETTINGS, indent=2) + '\n', encoding='utf-8')
    config = json.loads(path.read_text(encoding='utf-8'))
    if config.get('listen_host') != '127.0.0.1':
        raise ValueError('Safety restriction: listen_host must remain 127.0.0.1 (loopback only)')
    port = config.get('listen_port')
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError('listen_port must be an integer from 1 to 65535')
    if not isinstance(config.get('local_token'), str) or not config['local_token']:
        raise ValueError('local_token must be a non-empty string')
    # Older settings.json files predate v4.6; fill in without rewriting the file.
    config.setdefault('service_port', DEFAULT_SERVICE_PORT)
    sport = config['service_port']
    if not isinstance(sport, int) or not 1 <= sport <= 65535 or sport in (port, CRL_PORT):
        raise ValueError('service_port must be a free integer port other than listen_port and 8889')
    return config


def config_service_keys(settings: dict[str, Any]) -> list[str]:
    """Keys for Collapsed: settings.json, else config-keys.txt, else defaults."""
    keys = settings.get('config_service_keys')
    if not keys and CONFIG_KEYS_FILE.is_file():
        keys = [line.strip() for line in CONFIG_KEYS_FILE.read_text(encoding='utf-8-sig').splitlines()]
    if not keys:
        keys = list(DEFAULT_CONFIG_SERVICE_KEYS)
    clean = sorted({k for k in keys if isinstance(k, str) and re.fullmatch(r'SERVICEURL_[A-Z0-9_]{1,64}', k)})
    return clean


def plugin_manager_status(settings: dict[str, Any]) -> dict[str, str]:
    """Return a schema-valid Riot Client PluginManagerResource.

    The v0.9 config sometimes persisted {"state":"Running"}. Normalize that
    legacy value in memory; never overwrite the user's existing settings.json.
    """
    raw = settings.get('plugin_manager_status', DEFAULT_SETTINGS['plugin_manager_status'])
    if not isinstance(raw, dict):
        raise ValueError('plugin_manager_status must be a JSON object')
    state = raw.get('state')
    if state == 'Running':  # migrate old v0.9 config, if present
        state = 'PluginsInitialized'
    if state not in ('NotReady', 'PluginsInitialized'):
        raise ValueError('plugin_manager_status.state must be NotReady or PluginsInitialized')
    return {'state': state}



# Consistent dummy identity across all local-only endpoints.  Not a Riot PUUID
# issued by Riot, and no credentials are acquired from real Riot accounts.
_LOCAL_PLAYER_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, 'valarchive.local/offline-player-1'))
_LOCAL_PLAYER_NAME = 'ArchivePlayer'
_LOCAL_PLAYER_TAG = 'LOCAL'
_LOCAL_SESSION_KEY = 'localtest'
_LOCAL_PLAYER_CREATED_MS = 1601424000000  # Stable illustrative timestamp, not account history.


def local_alias_active_response() -> dict[str, Any]:
    """Documented fields of GET /player-account/aliases/v1/active."""
    return {
        'active': True,
        'created_datetime': _LOCAL_PLAYER_CREATED_MS,
        'game_name': _LOCAL_PLAYER_NAME,
        'summoner': False,
        'tag_line': _LOCAL_PLAYER_TAG,
    }


def local_alias_eligibility_response() -> dict[str, Any]:
    """Experimental 2020 alias-eligibility response grounded in client fields.

    Client 1.08's original executable exposes these field names together in its
    PlayerAlias parsing region: alias, errorCode, errorMessage, isSuccess,
    isTagLineCustomizable. The previous modern-style ``eligible`` JSON was
    rejected with BODY_DESERIALIZE_FAILURE during PlayerAliasManager init.

    This is a *schema hypothesis*, not a captured official 2020 response.
    Keep the local alias stable and disallow customization; never issue a
    real account operation or forward the request to Riot services.
    """
    return {
        'alias': local_alias_active_response(),
        'errorCode': '',
        'errorMessage': '',
        'isSuccess': True,
        'isTagLineCustomizable': False,
    }




# VALORANT 1.08 asks for /v1/config/dev1-undertest. In the archived
# executable, the parser names are LastApplication and Collapsed; public
# historical Config_FetchConfig documentation confirms these two fields.
# An empty collapsed map is deliberate: it is NOT a Riot production config,
# and inventing feature flags or remote API base URLs would be misleading.
#
# v4.6: Collapsed is no longer empty. The game resolves every later game-
# service URL by looking a SERVICEURL_* key up in this map and appending a
# path. The v3.7-v4.5 shutdown line "KEY NOT FOUND/session/v1/sessions//
# disconnect" is that lookup failing. An empty map would therefore pass
# ConfigManager and then break PlatformSessionManager, LoginQueueManager etc.
# Values are bare base URLs (no trailing slash) on the loopback service port.
def local_game_config_response(settings: dict[str, Any] | None = None) -> dict[str, Any]:
    settings = settings or DEFAULT_SETTINGS
    base = f"https://127.0.0.1:{settings.get('service_port', DEFAULT_SERVICE_PORT)}"
    return {
        'LastApplication': '2020-09-29T00:00:00Z',
        'Collapsed': {key: base for key in config_service_keys(settings)},
    }


# The archived Riot Client has /eula/v1/agreement/content, but the exact
# 2020 response format hasn't been captured. This is ONLY a parser probe.
# It does not represent Riot terms, a user's consent or a legal agreement.
def local_legal_placeholder_response() -> dict[str, Any]:
    return {
        'content': 'VALARCHIVE OFFLINE PROTOCOL TEST ONLY - no Riot agreement provided or accepted.',
        'agreementId': 'valarchive-offline-protocol-test',
        'locale': 'en_US',
        'version': 'offline-test-no-agreement',
    }


def local_privacy_placeholder_response() -> dict[str, Any]:
    # Local-only parser probe, not the text of any actual privacy policy.
    return {
        'content': 'VALARCHIVE OFFLINE PRIVACY TEST ONLY - no Riot privacy policy provided or accepted.',
        'agreementId': 'valarchive-offline-privacy-probe',
        'locale': 'en_US',
        'version': 'offline-test-no-policy',
    }


def local_chat_session_response() -> dict[str, Any]:
    """Based on the documented ChatSessionResponse shape, with local values."""
    return {
        'federated': False,
        'game_name': _LOCAL_PLAYER_NAME,
        'game_tag': _LOCAL_PLAYER_TAG,
        'loaded': True,
        'name': _LOCAL_PLAYER_NAME,
        'pid': _LOCAL_PLAYER_ID,
        'puuid': _LOCAL_PLAYER_ID,
        'region': 'na',
        'resource': 'VALARCHIVE-LOCAL',
        'state': 'connected',
    }


def local_product_session_response() -> dict[str, Any]:
    """An *experimental* specific-session shape based on documented session-map fields.

    This represents our local test game's configured launch, not a Riot-owned
    launcher session or proof that a real session is authenticated.
    """
    executable = (Path('D:/ValorantPrivate/VALORANT-1.08 Clean') /
                  'ShooterGame/Binaries/Win64/VALORANT-Win64-Shipping.exe')
    # The archived 1.08 client requests this synthetic Riot Client session
    # before ConfigManager starts. In earlier local fixtures the launch
    # arguments were [], contradicting the Windows process command line the
    # user verified. v4.2 makes the advertised deployment agree with the
    # launcher's confirmed -ares-deployment=na. This does not establish that
    # the client uses the product session to construct the config URL.
    launch_args = [
        'ShooterGame',
        '-remoting-app-port=8888',
        '-remoting-auth-token=localtest',
        '-ares-deployment=na',
        '-config-endpoint=https://127.0.0.1:8888',
    ]
    return {
        'exitCode': 0,
        'exitReason': None,
        'isInternal': False,
        'launchConfiguration': {
            'arguments': launch_args,
            'executable': str(executable),
            'locale': 'en_US',
            'voiceLocale': None,
            'workingDirectory': str(executable.parent),
        },
        'patchlineFullName': 'VALORANT',
        'patchlineId': 'live',
        'phase': 'Running',
        'productId': 'valorant',
        'version': 'release-01.08-10-471230',
    }

def local_userinfo_response() -> dict[str, str]:
    """A *synthetic offline fixture*, not a Riot authorization or signed token.

    Public Riot Client local API docs expose ``userInfo`` as a string. The
    archived POST endpoint is documented, but its exact 2020 return schema
    remains unverified. Keep the fixture stable across requests, loopback-only,
    and never obtain credentials or forward this identity to Riot services.
    """
    claims = {
        'sub': _LOCAL_PLAYER_ID,
        'acct': {'game_name': _LOCAL_PLAYER_NAME, 'tag_line': _LOCAL_PLAYER_TAG},
        'country': 'usa',
        'email_verified': False,
        'phone_number_verified': False,
        'player_plocale': 'en_US',
    }
    return {'userInfo': json.dumps(claims, separators=(',', ':'), ensure_ascii=True)}



# Local-only RMS fixture. Its idToken is intentionally NOT a valid Riot token.
# The archived Riot Client/LCU schema defines RiotMessagingServiceSession
# with idToken, sessionExpiration, state and tokenRefresh properties.
# This only models the structure; it does NOT create an RMS login.
_LOCAL_RMS_EXPIRATION = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat().replace('+00:00', 'Z')

def local_messaging_session_response() -> dict[str, str]:
    return {
        'idToken': 'VALARCHIVE_OFFLINE_TEST_NOT_A_REAL_RIOT_TOKEN',
        'sessionExpiration': _LOCAL_RMS_EXPIRATION,
        'state': 'Connected',
        'tokenRefresh': '',
    }

# Historic Riot Client local endpoint: AccessToken {expiry:int64, scopes:[str], token:str}.
# expiry is Unix seconds in captured 2020 examples (not milliseconds).
# The value below is ONLY an offline fixture; it is not a signed Riot OAuth token
# and cannot authorize requests to any Riot-owned service.
_LOCAL_ACCESS_TOKEN_EXPIRY = int((datetime.now(timezone.utc) + timedelta(hours=2)).timestamp())


def local_access_token_response() -> dict[str, Any]:
    return {
        'expiry': _LOCAL_ACCESS_TOKEN_EXPIRY,
        'scopes': ['openid', 'link', 'account'],
        'token': 'VALARCHIVE_LOCAL_TEST_NOT_A_RIOT_ACCESS_TOKEN',
    }


# Isolated, deliberately nonfunctional credentials. 2020-era public research
# documents the local entitlements response shape, but the entitlement itself
# is NOT granted by this emulator. No JWT is signed and nothing is forwarded.
_LOCAL_ENTITLEMENT_TEST_TOKEN = 'VALARCHIVE_OFFLINE_ENTITLEMENT_NOT_VALID_ON_RIOT'


def local_entitlements_response() -> dict[str, Any]:
    """Archival Riot Client 2020 endpoint fields; placeholder test values.

    Documented (2020-era): accessToken, entitlements, issuer, subject, token.
    Deliberately empty entitlement set prevents representing fabricated grants.
    """
    return {
        'accessToken': local_access_token_response()['token'],
        'entitlements': [],
        'issuer': 'https://entitlements.auth.riotgames.com',
        'subject': _LOCAL_PLAYER_ID,
        'token': _LOCAL_ENTITLEMENT_TEST_TOKEN,
    }


# Experimental local fixture for GET /rso-auth/v1/userinfo/valorant-client.
# The archived public endpoint list confirms this route but NOT its exact 2020
# schema. Provide a structured local user-info representation and a JWT-shaped
# token that is signed only by a fixed offline test secret (never Riot's key).
# Both fields identify the same LOCAL fake player. Neither can authenticate
# against Riot services, and the local server must remain loopback-only.
def local_client_userinfo_token_response() -> dict[str, str]:
    claims = json.loads(local_userinfo_response()['userInfo'])
    now = int(datetime.now(timezone.utc).timestamp())
    token_claims = dict(claims)
    token_claims.update({
        'iss': 'valarchive.local',
        'aud': 'valorant-client',
        'iat': now,
        'exp': now + 7200,
    })
    def b64url(obj: dict[str, Any]) -> str:
        data = json.dumps(obj, separators=(',', ':'), sort_keys=True).encode('utf-8')
        return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')
    header = b64url({'alg': 'HS256', 'typ': 'JWT'})
    payload = b64url(token_claims)
    signing_input = f'{header}.{payload}'
    # This development-only key is neither private nor trusted by Riot.
    mac = hmac.new(b'VALARCHIVE-OFFLINE-JWT-TEST-ONLY-NOT-RIOT',
                   signing_input.encode('ascii'), hashlib.sha256).digest()
    signature = base64.urlsafe_b64encode(mac).rstrip(b'=').decode('ascii')
    return {
        'token': f'{signing_input}.{signature}',
        'userInfo': local_userinfo_response()['userInfo'],
    }


def local_client_authorization_response() -> dict[str, Any]:
    """Experimental *local* client authorization fixture, NOT Riot authorization.

    The 1.08 response schema for /rso-auth/v2/authorizations has not been
    verified. All credentials here are visibly invalid on any real service.
    The game log must confirm what fields it actually accepts next.
    """
    access = local_access_token_response()
    return {
        'clientId': 'valorant-client',
        'subject': _LOCAL_PLAYER_ID,
        'state': 'Authorized',
        'accessToken': access['token'],
        'idToken': 'VALARCHIVE_OFFLINE_ID_TOKEN_NOT_VALID_ON_RIOT',
        'token': access['token'],
        'expiry': access['expiry'],
        'scopes': access['scopes'],
        'tokenType': 'Bearer',
    }


def local_presences_response() -> dict[str, Any]:
    # GET /chat/v4/presences is documented to return {"presences": [...]}.
    # No real friends or online players exist in this isolated backend.
    return {'presences': []}


# VALARCHIVE v3.8: minimal, explicitly offline-only responses for the six
# auxiliary 501s seen in the 1.08 October 22 capture. Riot Client endpoint
# documentation establishes the conversation collection schema but not the
# exact response bodies for 2020 chat settings / locale. Those are probes,
# NOT verified wire captures or real chats, settings or language entitlements.
# No calls are forwarded to Riot and no accounts are created.
def local_chat_conversations_response() -> dict[str, Any]:
    # Documented conversation collection response. No active match/party exists.
    return {'conversations': []}


def local_chat_settings_response() -> dict[str, Any]:
    # Exact 1.08 response schema remains UNKNOWN. Deliberately empty;
    # inspect game logs for BODY_DESERIALIZE_FAILURE after testing.
    return {}


def local_product_locale_response() -> dict[str, Any]:
    # Experimental, not confirmed from a 2020 response capture.
    return {'locale': 'en_US'}


# The 1.08 client rejects our v3.8 object with BODY_DESERIALIZE_FAILURE.
# No public 2020 schema was found: these are isolated, clearly unverified
# candidate representations. Select with --locale-fixture rather than
# repeatedly replacing backend.py or modifying Riot client/game files.
LOCALE_FIXTURE_CHOICES = ('array', 'locales_object', 'camel_object', 'v38_object')


def local_available_locales_response(fixture: str = 'array') -> Any:
    if fixture == 'array':
        return ['en_US']
    if fixture == 'locales_object':
        return {'locales': ['en_US']}
    if fixture == 'camel_object':
        return {'availableLocales': ['en_US'], 'defaultLocale': 'en_US'}
    if fixture == 'v38_object':
        return {'available_locales': ['en_US'], 'default_locale': 'en_US'}
    raise ValueError('Unsupported locale fixture; valid values: ' + ', '.join(LOCALE_FIXTURE_CHOICES))


def ensure_certificate(cert_dir: Path = CERT_DIR) -> tuple[Path, Path]:
    """Create an offline local test CA with a real signed revocation list.

    The CRL URL is loopback-only, and the issuance key is intentionally never
    saved. The CRL is valid for the 30-day life of the leaf certificate.
    Never rewrite partial or expired certs silently; changing trust roots
    unexpectedly caused the previous test failures.
    """
    cert_dir.mkdir(parents=True, exist_ok=True)
    root_file = cert_dir / 'valarchive-root.crt'
    cert_file = cert_dir / 'valarchive-server.crt'
    chain_file = cert_dir / 'valarchive-server-chain.pem'
    key_file = cert_dir / 'valarchive-server.key'
    crl_file = cert_dir / 'valarchive.crl'
    files = (root_file, cert_file, chain_file, key_file, crl_file)
    present = [x.is_file() for x in files]
    if all(present):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        root = x509.load_pem_x509_certificate(root_file.read_bytes())
        leaf = x509.load_pem_x509_certificate(cert_file.read_bytes())
        crl = x509.load_der_x509_crl(crl_file.read_bytes())
        now = datetime.now(timezone.utc)
        if leaf.not_valid_after_utc < now or root.not_valid_after_utc < now or crl.next_update_utc < now:
            raise RuntimeError('v0.7 TLS certificate or CRL expired; archive this v07 directory before creating a new test identity.')
        if chain_file.read_bytes() != cert_file.read_bytes() + root_file.read_bytes():
            raise RuntimeError('v0.7 certificate chain does not match generated leaf/root; refused to start')
        return chain_file, key_file
    if any(present):
        raise RuntimeError('Incomplete v0.7 certificate set; do not rotate a previously trusted CA automatically.')

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, AuthorityInformationAccessOID

    now = datetime.now(timezone.utc)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'VALARCHIVEBACKEND Local Test Root v07')])
    root = (x509.CertificateBuilder()
        .subject_name(root_name).issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=10))
        .not_valid_after(now + timedelta(days=45))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False,
                                     decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256()))

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    crl_uri = f'http://127.0.0.1:{CRL_PORT}/ca.crl'
    issuer_uri = f'http://127.0.0.1:{CRL_PORT}/ca.crt'
    leaf = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')]))
        .issuer_name(root_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=10))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address('127.0.0.1')),
            x509.DNSName('localhost'),
            # v4.8: the dedicated config-endpoint host on its loopback alias.
            x509.IPAddress(ipaddress.ip_address(CONFIG_ENDPOINT_IP)),
            x509.DNSName(CONFIG_ENDPOINT_HOST),
        ]), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=True, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False,
                                     decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(crl_uri)],
            relative_name=None, reasons=None, crl_issuer=None,
        )]), critical=False)
        .add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier(issuer_uri)),
        ]), critical=False)
        .sign(root_key, hashes.SHA256()))

    crl = (x509.CertificateRevocationListBuilder()
        .issuer_name(root_name)
        .last_update(now - timedelta(minutes=10))
        .next_update(now + timedelta(days=32))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256()))

    root_bytes = root.public_bytes(serialization.Encoding.PEM)
    leaf_bytes = leaf.public_bytes(serialization.Encoding.PEM)
    root_file.write_bytes(root_bytes)
    cert_file.write_bytes(leaf_bytes)
    chain_file.write_bytes(leaf_bytes + root_bytes)
    key_file.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    crl_file.write_bytes(crl.public_bytes(serialization.Encoding.DER))
    return chain_file, key_file


class CrlHandler(BaseHTTPRequestHandler):
    server_version = 'V108LocalCRL/0.7'
    sys_version = ''
    def log_message(self, *_):
        return
    def do_GET(self):
        return self._serve_file(False)
    def do_HEAD(self):
        return self._serve_file(True)
    def _serve_file(self, head_only=False):
        if self.path == '/ca.crl':
            raw = (CERT_DIR / 'valarchive.crl').read_bytes()
            content_type = 'application/pkix-crl'
        elif self.path == '/ca.crt':
            raw = ssl.PEM_cert_to_DER_cert((CERT_DIR / 'valarchive-root.crt').read_text(encoding='ascii'))
            content_type = 'application/pkix-cert'
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'public, max-age=60')
        self.end_headers()
        if not head_only:
            self.wfile.write(raw)
        LOG.info('Certificate authority resource served: %s', self.path)


def safe_path(raw_target: str) -> str:
    """Redact querystrings, IDs, long path parameters, controls before logging."""
    target = urlsplit(raw_target).path
    if target.startswith('/product-session/v1/external-sessions/'):
        # Session IDs in paths may be sensitive (or reuse the local test token).
        return '/product-session/v1/external-sessions/{redacted}'
    result = []
    for segment in target.split('/'):
        if UUID_RE.fullmatch(segment) or len(segment) > 36:
            result.append('{redacted}')
        else:
            result.append(re.sub(r'[^a-zA-Z0-9._~%-]', '?', segment))
    return ('/'.join(result))[:240]


def json_body(obj: Any) -> bytes:
    return (json.dumps(obj, separators=(',', ':'), ensure_ascii=True) + '\n').encode('utf-8')


def validate_basic(authorization: str | None, user: str, token: str) -> bool:
    if not authorization or not authorization.lower().startswith('basic '):
        return False
    try:
        payload = base64.b64decode(authorization[6:].strip(), validate=True).decode('utf-8')
    except (ValueError, UnicodeDecodeError):
        return False
    return hmac.compare_digest(payload, f'{user}:{token}')


# RFC 6455 local WebSocket framing helpers. Restrict frame sizes and never log
# payloads: events may contain user or session secrets.
WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
MAX_WS_FRAME = 256 * 1024


def read_exact(stream, length: int) -> bytes:
    remaining = length
    pieces = []
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError('WebSocket peer closed')
        pieces.append(chunk)
        remaining -= len(chunk)
    return b''.join(pieces)


def read_ws_frame(stream) -> tuple[int, bytes, bool]:
    head = read_exact(stream, 2)
    fin = bool(head[0] & 0x80)
    opcode = head[0] & 0x0F
    if head[0] & 0x70:
        raise ValueError('unsupported WebSocket extension bits')
    masked = bool(head[1] & 0x80)
    count = head[1] & 0x7F
    if count == 126:
        count = struct.unpack('!H', read_exact(stream, 2))[0]
    elif count == 127:
        count = struct.unpack('!Q', read_exact(stream, 8))[0]
    if count > MAX_WS_FRAME:
        raise ValueError('oversized WebSocket frame')
    if not masked:
        raise ValueError('unmasked client frame')
    mask = read_exact(stream, 4)
    raw = read_exact(stream, count)
    return opcode, bytes(v ^ mask[i % 4] for i, v in enumerate(raw)), fin


def ws_frame(opcode: int, payload: bytes) -> bytes:
    if len(payload) < 126:
        header = bytes([0x80 | opcode, len(payload)])
    elif len(payload) < 65536:
        header = bytes([0x80 | opcode, 126]) + struct.pack('!H', len(payload))
    else:
        header = bytes([0x80 | opcode, 127]) + struct.pack('!Q', len(payload))
    return header + payload


def ws_wamp_welcome() -> bytes:
    # The documented Riot Client local event channel uses WAMP v1.
    return json.dumps([0, str(uuid.uuid4()), 1, 'VALARCHIVEBACKEND'], separators=(',', ':')).encode('utf-8')

class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, settings, ssl_context, logs_path):
        self.settings = settings
        self.ssl_context = ssl_context
        self.logs_path = logs_path
        self._plugin_status_lock = threading.Lock()
        self._plugin_status_last_log = 0.0
        self._plugin_status_suppressed = 0
        self._userinfo_last_log = 0.0
        self._userinfo_suppressed = 0
        super().__init__(address, handler)

    def get_request(self):
        # ThreadingHTTPServer accepts TLS *before* HTTP parsing. A failed
        # handshake is logged as such, not incorrectly diagnosed as an HTTP error.
        while True:
            connection, addr = self.socket.accept()
            try:
                connection.settimeout(7)
                wrapped = self.ssl_context.wrap_socket(connection, server_side=True)
                wrapped.settimeout(12)
                return wrapped, addr
            except ssl.SSLError as exc:
                LOG.warning('TLS handshake failed from local client: %s', str(exc))
                connection.close()
            except OSError as exc:
                LOG.warning('Connection dropped during TLS handshake: %s', type(exc).__name__)
                connection.close()

    def record(self, item: dict[str, Any]):
        with LOG_LOCK:
            with self.logs_path.open('a', encoding='utf-8') as out:
                out.write(json.dumps(item, sort_keys=True) + '\n')


class Handler(BaseHTTPRequestHandler):
    server: LocalServer
    protocol_version = 'HTTP/1.1'
    server_version = 'V108LocalBackend/0.1'
    sys_version = ''

    def log_message(self, fmt, *args):
        # Never emit raw request lines: query strings / Authorization are sensitive.
        return

    def send_json(self, status: int, body: Any, extra: dict[str, str] | None = None):
        raw = json_body(body)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(raw)
        self.close_connection = True

    def send_empty(self, status: int):
        """Correct zero-length response for idempotent local DELETE cleanup."""
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.close_connection = True

    def handle_websocket(self):
        # Riot's local event channel is a WSS WebSocket using WAMP v1. This
        # probe deliberately does not manufacture real Riot events or sessions.
        label = safe_path(self.path)
        settings = self.server.settings
        if not validate_basic(self.headers.get('Authorization'), settings.get('local_username', 'riot'), settings['local_token']):
            self.send_json(401, {'error': 'unauthorized'}, {'WWW-Authenticate': 'Basic realm="RiotRemoting"'})
            self.server.record({'at': datetime.now(timezone.utc).isoformat(timespec='milliseconds'), 'method': 'WS', 'path': label, 'status': 401})
            LOG.warning('WebSocket authentication missing/incorrect (local test token required)')
            return
        key = self.headers.get('Sec-WebSocket-Key', '')
        try:
            if len(base64.b64decode(key, validate=True)) != 16:
                raise ValueError('invalid key length')
        except (ValueError, UnicodeError):
            self.send_json(400, {'error': 'invalid_websocket_key'})
            return
        requested_protocols = [part.strip() for part in self.headers.get('Sec-WebSocket-Protocol', '').split(',')]
        if self.headers.get('Sec-WebSocket-Version', '') != '13':
            self.send_json(426, {'error': 'websocket_version_13_required'}, {'Sec-WebSocket-Version': '13'})
            return
        if 'wamp' not in requested_protocols:
            self.send_json(400, {'error': 'wamp_subprotocol_required'})
            LOG.warning('WebSocket attempted without WAMP subprotocol')
            return
        accept = base64.b64encode(hashlib.sha1((key + WS_MAGIC).encode('ascii')).digest()).decode('ascii')
        self.send_response(101, 'Switching Protocols')
        self.send_header('Upgrade', 'websocket')
        self.send_header('Connection', 'Upgrade')
        self.send_header('Sec-WebSocket-Accept', accept)
        self.send_header('Sec-WebSocket-Protocol', 'wamp')
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        LOG.info('WAMP WebSocket established on %s (local dummy session)', label)
        self.server.record({'at': datetime.now(timezone.utc).isoformat(timespec='milliseconds'), 'method': 'WSS', 'path': label, 'status': 101})
        self.wfile.write(ws_frame(1, ws_wamp_welcome()))
        self.wfile.flush()
        # A blank event stream is expected: no real Riot Client event producer.
        self.connection.settimeout(90)
        try:
            while True:
                opcode, payload, fin = read_ws_frame(self.rfile)
                if opcode == 8:  # close
                    self.wfile.write(ws_frame(8, payload[:125]))
                    self.wfile.flush()
                    break
                if opcode == 9:  # ping
                    self.wfile.write(ws_frame(10, payload[:125]))
                    self.wfile.flush()
                    continue
                if opcode != 1 or not fin:
                    # No binary or fragmented messages in this minimal probe.
                    LOG.info('WebSocket received unsupported frame opcode=%s', opcode)
                    break
                try:
                    message = json.loads(payload.decode('utf-8'))
                except (ValueError, UnicodeError):
                    LOG.warning('WebSocket received non-JSON data (content omitted)')
                    break
                if not isinstance(message, list) or not message or not isinstance(message[0], int):
                    LOG.warning('WebSocket received non-WAMP message (content omitted)')
                    continue
                message_type = message[0]
                if message_type in (5, 6):
                    # Subscription names are categorical; do not log the raw topic.
                    LOG.info('WAMP %s requested', 'subscribe' if message_type == 5 else 'unsubscribe')
                    self.server.record({'at': datetime.now(timezone.utc).isoformat(timespec='milliseconds'), 'method': 'WAMP', 'event': 'subscribe' if message_type == 5 else 'unsubscribe'})
                elif message_type == 2 and len(message) >= 3:
                    # WAMP 1.0 CALLERROR rather than false success. Echo only
                    # bounded, non-sensitive request ID.
                    call_id = message[1]
                    if isinstance(call_id, str) and len(call_id) <= 64 and re.fullmatch(r'[a-zA-Z0-9-]+', call_id):
                        error = [4, call_id, 'com.valarchive.not_implemented', 'Local test server does not implement RPC']
                        self.wfile.write(ws_frame(1, json.dumps(error).encode('utf-8')))
                        self.wfile.flush()
                    LOG.info('WAMP RPC call received; not implemented (name and arguments omitted)')
                else:
                    LOG.info('WAMP message type=%s received (content omitted)', message_type)
        except (socket.timeout, TimeoutError):
            LOG.info('WAMP connection idle timeout')
        except (OSError, EOFError):
            LOG.info('WAMP connection closed')
        except ValueError as exc:
            LOG.warning('WAMP frame rejected: %s', str(exc))
        finally:
            self.close_connection = True

    def handle_request(self):
        endpoint = urlsplit(self.path).path
        if self.command == 'GET' and self.headers.get('Upgrade', '').lower() == 'websocket':
            return self.handle_websocket()
        label = safe_path(self.path)
        settings = self.server.settings
        status = 501
        response: Any = {'error': 'not_implemented', 'message': 'Endpoint not implemented in local Phase 1 backend'}
        extra = {}
        if endpoint == '/health' and self.command in ('GET', 'HEAD'):
            status = 200
            response = {'status': 'ok', 'service': 'valorant108-local-backend', 'phase': 1, 'backend_version': BACKEND_VERSION, 'locale_fixture': settings.get('locale_fixture', 'array')}
        elif CONFIG_PATH_RE.fullmatch(endpoint) and self.command in ('GET', 'HEAD'):
            # v4.6: any region, any case (the Nov 11 run asked for /v1/config/NA).
            # The config service is NOT Riot Client remoting, so it never sends
            # our Basic credentials. v4.2 would have answered 401 here.
            status = 200
            response = local_game_config_response(settings)
        elif not validate_basic(self.headers.get('Authorization'), settings.get('local_username', 'riot'), settings['local_token']):
            status = 401
            response = {'error': 'unauthorized', 'message': 'Local test credentials are required'}
            extra['WWW-Authenticate'] = 'Basic realm="RiotRemoting"'
        elif endpoint == '/system/v1/builds' and self.command in ('GET', 'HEAD'):
            status = 200
            response = settings['build_info']
        elif endpoint == '/process-control/v1/process' and self.command in ('GET', 'HEAD'):
            # Riot Client ProcessControlProcess contract: status (string) and
            # restart-countdown-seconds (number). This describes this local
            # emulated control-plane process, never the actual Riot process.
            status = 200
            response = {'status': 'Running', 'restart-countdown-seconds': 0.0}
        elif endpoint == '/plugin-manager/v1/status' and self.command in ('GET', 'HEAD'):
            # PluginManagerResource.state: NotReady | PluginsInitialized.
            # Riot Client schema, unlike the invalid v0.9 value "Running".
            status = 200
            response = plugin_manager_status(settings)
        elif endpoint == '/rso-auth/v1/authorization/userinfo' and self.command in ('GET', 'POST'):
            # IMPORTANT: This is local protocol research, not authentication.
            # POST is a documented Riot Client API operation, but the exact 1.08
            # response schema hasn't been verified. The public GET contract
            # is {'userInfo': string}; offer that structure as a *test fixture*.
            # Do not read, store, forward, or log the POST body.
            status = 200
            response = local_userinfo_response()
        elif endpoint == '/riot-messaging-service/v1/session' and self.command in ('GET', 'HEAD'):
            # Experimental local session resource. The 2016 Riot Client Swagger
            # schema is a reasonable starting point, NOT a verified 2020 payload.
            # No real auth, network session or Riot token is manufactured.
            status = 200
            response = local_messaging_session_response()
        elif endpoint == '/player-account/aliases/v1/active' and self.command in ('GET', 'HEAD'):
            # Name/tagline structure is documented, but not version-pinned to 1.08.
            status = 200
            response = local_alias_active_response()
        elif endpoint == '/player-account/aliases/v1/eligibility' and self.command == 'POST':
            # 1.08 parser field names inspected from original executable.
            # Exact success payload remains experimental and offline-only.
            status = 200
            response = local_alias_eligibility_response()
        elif endpoint == '/rso-auth/v1/userinfo/valorant-client' and self.command in ('GET', 'HEAD'):
            # v1.6 game's first fatal RSOQueryUserInfoFail; exact wire format
            # isn't publicly version-pinned. All values are local-only.
            status = 200
            response = local_client_userinfo_token_response()
        elif endpoint == '/rso-auth/v1/authorization/access-token' and self.command in ('GET', 'HEAD'):
            # The immediate v1.4 RSOManager InitFailure (RSOQueryTokenFail).
            # Local fixture only; does not grant authenticated Riot privileges.
            status = 200
            response = local_access_token_response()
        elif endpoint == '/entitlements/v1/token' and self.command in ('GET', 'HEAD'):
            # RSOManager's v1.5 fatal startup blocker (RSOQueryEntitlementsFail).
            # Archived endpoint shape, but explicitly INVALID local credentials.
            status = 200
            response = local_entitlements_response()
        elif endpoint == '/rso-auth/v2/authorizations/valorant-client' and self.command in ('GET', 'HEAD'):
            # 1.08 first queries the client auth, then attempts POST creation.
            # Local fixture only; schema still experimental.
            status = 200
            response = local_client_authorization_response()
        elif endpoint == '/rso-auth/v2/authorizations' and self.command == 'POST':
            # Do not read, print, retain or forward the request body. The local
            # client is the only caller and response grants no Riot privileges.
            status = 200
            response = local_client_authorization_response()
        # v3.8: auxiliary chat endpoints observed as HTTP 501 in v3.7.
        # The documented conversation collection schema has a top-level
        # `conversations` array. Isolated archive has no party/match/chat.
        elif endpoint in (
            '/chat/v6/conversations/ares-pregame',
            '/chat/v6/conversations/ares-parties',
            '/chat/v6/conversations/ares-coregame',
        ) and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_chat_conversations_response()
        elif endpoint == '/chat/v1/settings' and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_chat_settings_response()
        elif endpoint == '/riotclient/product-locales/products/valorant/patchlines/live' and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_product_locale_response()
        elif endpoint == '/rnet-product-registry/v4/available-product-locales/products/valorant/patchlines/live' and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_available_locales_response(settings.get('locale_fixture', 'array'))
        # v3.8: idempotent cleanup of local synthetic sessions, after game
        # termination. Never interpret these as real Riot sessions.
        elif endpoint in (
            '/rso-auth/v1/session',
            '/voice-chat/v3/sessions/valorant',
            '/chat/v2/me',
            '/rso-auth/v2/authorizations/valorant-client',
        ) and self.command == 'DELETE':
            status = 204
            response = {}
        elif endpoint == '/chat/v4/presences' and self.command in ('GET', 'HEAD'):
            # The second v1.4 failure: PresenceManager initialization.
            # Schema documented as an object containing a presences array.
            status = 200
            response = local_presences_response()
        elif endpoint == '/eula/v1/agreement/content' and self.command in ('GET', 'HEAD'):
            # Unknown 2020 schema. Explicit non-agreement placeholder avoids
            # fabricating legal consent or a Riot Terms of Service version.
            status = 200
            response = local_legal_placeholder_response()
        elif endpoint == '/eula/v1/privacy-policy/content' and self.command in ('GET', 'HEAD'):
            # Experimental response shape only. This contains no Riot policy
            # text, and must not be construed as agreement or consent.
            status = 200
            response = local_privacy_placeholder_response()
        elif endpoint == '/chat/v1/session' and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_chat_session_response()
        elif endpoint == '/product-session/v1/external-sessions' and self.command in ('GET', 'HEAD'):
            # The documented collection endpoint returns a map of session ID to resource.
            status = 200
            response = {_LOCAL_SESSION_KEY: local_product_session_response()}
        elif endpoint == f'/product-session/v1/external-sessions/{_LOCAL_SESSION_KEY}' and self.command in ('GET', 'HEAD'):
            # The specific-session path is experimental for this 2020 client.
            status = 200
            response = local_product_session_response()
        # Unknown calls are intentionally visible as 501s, not false successes.
        if status == 204:
            self.send_empty(status)
        else:
            self.send_json(status, response, extra)
        self.server.record({
            'at': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
            'method': self.command,
            'path': label,
            'status': status,
        })
        if endpoint == '/plugin-manager/v1/status':
            # Client can poll this endpoint dozens of times per second.
            # Keep every request in the JSONL trace but throttle console spam.
            import time
            now = time.monotonic()
            with self.server._plugin_status_lock:
                if now - self.server._plugin_status_last_log >= 5.0:
                    skipped = self.server._plugin_status_suppressed
                    self.server._plugin_status_suppressed = 0
                    self.server._plugin_status_last_log = now
                    LOG.info('%s %s -> %s%s', self.command, label, status,
                             f' ({skipped} identical requests since previous print)' if skipped else '')
                else:
                    self.server._plugin_status_suppressed += 1
        elif endpoint == '/rso-auth/v1/authorization/userinfo':
            # Same treatment as plugin-manager polling; all calls remain
            # accounted for in JSONL without flooding the terminal.
            import time
            now = time.monotonic()
            with self.server._plugin_status_lock:
                if now - self.server._userinfo_last_log >= 5.0:
                    skipped = self.server._userinfo_suppressed
                    self.server._userinfo_suppressed = 0
                    self.server._userinfo_last_log = now
                    LOG.info('%s %s -> %s (OFFLINE FIXTURE)%s',
                             self.command, label, status,
                             f' ({skipped} requests suppressed)' if skipped else '')
                else:
                    self.server._userinfo_suppressed += 1
        else:
            fixture = (' (LOCAL TEST DATA)' if endpoint in (
                '/player-account/aliases/v1/active',
                '/player-account/aliases/v1/eligibility',
                '/chat/v1/session',
                '/product-session/v1/external-sessions',
                f'/product-session/v1/external-sessions/{_LOCAL_SESSION_KEY}',
            ) and status == 200 else '')
            LOG.info('%s %s -> %s%s', self.command, label, status, fixture)

    do_GET = handle_request
    do_HEAD = handle_request
    do_POST = handle_request
    do_PUT = handle_request
    do_PATCH = handle_request
    do_DELETE = handle_request


# ──────────────────────────────────────────────────────────────────────
# v4.7: Game-service fixture responses.
#
# After ConfigManager resolves SERVICEURL_* from Collapsed, the game
# contacts each service by appending its own path to the base URL.
# All base URLs point at 127.0.0.1:8890. These are EXPERIMENTAL local
# fixtures, not verified 2020 wire captures. Schema guesses are based
# on the field names the 1.08 executable references and public API
# documentation from the Riot Client ecosystem.
#
# The goal is to advance the client past its initialization sequence
# (RSOManager → PlatformSessionManager → LoginQueueManager → …) to
# reach loopState "MENUS", where the main menu renders.
# ──────────────────────────────────────────────────────────────────────

# Regex helpers for PUUID path segments
_PUUID_SEG = r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'
SESSION_PATH_RE = re.compile(rf'^/session/v1/sessions(?:/({_PUUID_SEG}))?(?:/(.+))?$', re.IGNORECASE)
PARTY_PLAYER_RE = re.compile(rf'^/parties/v1/players/({_PUUID_SEG})$', re.IGNORECASE)
PREGAME_PLAYER_RE = re.compile(rf'^/pregame/v1/players/({_PUUID_SEG})$', re.IGNORECASE)
COREGAME_PLAYER_RE = re.compile(rf'^/core-game/v1/players/({_PUUID_SEG})$', re.IGNORECASE)
MMR_PLAYER_RE = re.compile(rf'^/mmr/v1/players/({_PUUID_SEG})$', re.IGNORECASE)
CONTRACTS_RE = re.compile(rf'^/contracts/v1/contracts/({_PUUID_SEG})$', re.IGNORECASE)
STOREFRONT_RE = re.compile(rf'^/store/v2/storefront/({_PUUID_SEG})$', re.IGNORECASE)
WALLET_RE = re.compile(rf'^/store/v1/wallet/({_PUUID_SEG})$', re.IGNORECASE)
LOADOUT_RE = re.compile(rf'^/personalization/v2/players/({_PUUID_SEG})/playerloadout$', re.IGNORECASE)
ACCOUNTXP_RE = re.compile(rf'^/account-xp/v1/players/({_PUUID_SEG})$', re.IGNORECASE)
MATCHHISTORY_RE = re.compile(rf'^/match-history/v1/history/({_PUUID_SEG})$', re.IGNORECASE)
FAVORITES_RE = re.compile(rf'^/favorites/v1/players/({_PUUID_SEG})/favorites$', re.IGNORECASE)
RESTRICTIONS_RE = re.compile(r'^/restrictions/v3/penalties$', re.IGNORECASE)
LOGINQUEUE_RE = re.compile(r'^/login-queue/v2/[a-z]+/login/products/valorant/regions/[a-z]+$', re.IGNORECASE)


def local_session_response(puuid: str | None = None) -> dict[str, Any]:
    """Experimental session resource for SERVICEURL_SESSION.

    The critical field is ``loopState``. The 1.08 client uses it to decide
    what UI to show: "MENUS" is the main menu. Without a valid session the
    game stalls in PlatformSessionManager init. Schema fields are drawn from
    documented SessionResponse and the 1.08 executable's string references.
    This is NOT a real authenticated Riot session.
    """
    subject = puuid or _LOCAL_PLAYER_ID
    return {
        'subject': subject,
        'cxnState': 'CONNECTED',
        'clientIP': '127.0.0.1',
        'product': 'valorant',
        'patchline': 'live',
        'platform': {
            'platformType': 'PC',
            'platformOS': 'Windows',
            'platformOSVersion': '10.0',
            'platformChipset': 'Unknown',
        },
        'featureFlags': {},
        'launchConfiguration': {
            'arguments': [],
            'executable': '',
            'locale': 'en_US',
            'voiceLocale': 'en_US',
        },
        'isPlaytimeRestricted': False,
        'playtimeNotification': '',
        'isRestricted': False,
        'userinfoValidTime': 0,
        'restrictionType': '',
        'clientVersion': 'release-01.08-shipping-10-471230',
        'clientPlatform': 'ew0KCSJwbGF0Zm9ybVR5cGUiOiAiUEMiLA0KCSJwbGF0Zm9ybU9TIjogIldpbmRvd3MiLA0KCSJwbGF0Zm9ybU9TVmVyc2lvbiI6ICIxMC4wIiwNCgkicGxhdGZvcm1DaGlwc2V0IjogIlVua25vd24iDQp9',
        'loopState': 'MENUS',
        'loopStateMetadata': '',
        'version': 0,
        'lastHeartbeatTime': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'playtimeMinutes': 0,
        'reconnect': False,
    }


def local_loginqueue_response() -> dict[str, Any]:
    """SERVICEURL_LOGINQUEUE response: already past the queue.

    The 1.08 login queue service returns queue position and estimated wait.
    A local backend has no queue; the player is immediately through.
    """
    return {
        'cheatData': {
            'atos': {},
            'gc': 0,
            'cs': '',
            'sv': '',
        },
        'isAllowed': True,
        'token': 'VALARCHIVE_LOCAL_QUEUE_TOKEN_NOT_VALID',
    }


def local_content_response() -> dict[str, Any]:
    """SERVICEURL_CONTENT: minimal content manifest.

    The full content response is hundreds of KB (agents, maps, chromas,
    sprays, weapon skins, etc.). This is the absolute minimum so the
    client can proceed past ContentManager init. If the game crashes or
    fails here, the response will need expansion based on game log errors.
    """
    return {
        'DisabledIDs': [],
        'Seasons': [],
        'Events': [],
        'Characters': [],
        'Maps': [],
        'Chromas': [],
        'Skins': [],
        'SkinLevels': [],
        'Equips': [],
        'GameModes': [],
        'Sprays': [],
        'SprayLevels': [],
        'Charms': [],
        'CharmLevels': [],
        'PlayerCards': [],
        'PlayerTitles': [],
        'StorefrontItems': [],
    }


def local_party_player_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_PARTY: player's current party (solo).

    The game needs to know the player's party state. A solo player has
    their own party. Schema based on documented PartyPlayer fields.
    """
    party_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f'valarchive.local/party/{puuid}'))
    return {
        'Subject': puuid,
        'Version': 0,
        'CurrentPartyID': party_id,
        'Invites': None,
        'Requests': [],
        'PlatformInfo': {
            'platformType': 'PC',
            'platformOS': 'Windows',
            'platformOSVersion': '10.0',
            'platformChipset': 'Unknown',
        },
    }


def local_party_response(puuid: str) -> dict[str, Any]:
    """Full party object for the solo player."""
    party_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f'valarchive.local/party/{puuid}'))
    return {
        'ID': party_id,
        'MUCName': '',
        'VoiceRoomID': '',
        'Version': 0,
        'ClientVersion': 'release-01.08-shipping-10-471230',
        'Members': [{
            'Subject': puuid,
            'CompetitiveTier': 0,
            'PlayerIdentity': {
                'Subject': puuid,
                'PlayerCardID': '',
                'PlayerTitleID': '',
                'AccountLevel': 1,
                'PreferredLevelBorderID': '',
                'Incognito': False,
                'HideAccountLevel': False,
            },
            'SeasonalBadgeInfo': None,
            'IsOwner': True,
            'QueueEligibleRemainingAccountLevels': 0,
            'Pings': [],
            'IsReady': True,
            'IsModerator': True,
            'UseBroadcastHUD': False,
            'PlatformType': 'PC',
        }],
        'State': 'DEFAULT',
        'PreviousState': '',
        'StateTransitionReason': '',
        'Accessibility': 'OPEN',
        'CustomGameData': {
            'Settings': {},
            'Membership': {},
            'MaxPartySize': 5,
            'AutobalanceEnabled': False,
            'AutobalanceMinPlayers': 0,
        },
        'MatchmakingData': {
            'QueueID': '',
            'PreferredGamePods': [],
            'SkillDisparityRRPenalty': 0,
        },
        'Invites': None,
        'Requests': [],
        'QueueEntryTime': '0001-01-01T00:00:00Z',
        'ErrorNotification': {
            'ErrorType': '',
            'ErroredPlayers': None,
        },
        'RestrictedSeconds': 0,
        'EligibleQueues': [],
        'QueueIneligibilities': [],
        'CheatData': {
            'GamePodOverride': '',
            'ForcePostGameProcessing': False,
        },
        'XPBonuses': [],
    }


def local_pregame_not_found(puuid: str) -> dict[str, Any]:
    """SERVICEURL_PREGAME: player is NOT in agent select."""
    return {
        'httpStatus': 404,
        'errorCode': 'RESOURCE_NOT_FOUND',
        'message': f'Player {puuid} is not in a pregame',
    }


def local_coregame_not_found(puuid: str) -> dict[str, Any]:
    """SERVICEURL_COREGAME: player is NOT in an active match."""
    return {
        'httpStatus': 404,
        'errorCode': 'RESOURCE_NOT_FOUND',
        'message': f'Player {puuid} is not in a game',
    }


def local_mmr_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_MMR: unranked player with no history."""
    return {
        'Version': 0,
        'Subject': puuid,
        'NewPlayerExperienceFinished': False,
        'QueueSkills': {},
        'LatestCompetitiveUpdate': {
            'MatchID': '',
            'MapID': '',
            'SeasonID': '',
            'MatchStartTime': 0,
            'TierAfterUpdate': 0,
            'TierBeforeUpdate': 0,
            'RankedRatingAfterUpdate': 0,
            'RankedRatingBeforeUpdate': 0,
            'RankedRatingEarned': 0,
            'RankedRatingPerformanceBonus': 0,
            'CompetitiveMovement': 'STABLE',
            'AFKPenalty': 0,
        },
        'IsLeaderboardAnonymized': False,
        'IsActRankBadgeHidden': False,
    }


def local_name_response(puuids: list[str]) -> list[dict[str, str]]:
    """SERVICEURL_NAME: resolve PUUIDs to game names.

    PUT /name-service/v2/players receives a JSON array of PUUIDs
    and returns an array of name records.
    """
    results = []
    for puuid in puuids:
        if puuid == _LOCAL_PLAYER_ID:
            results.append({
                'DisplayName': _LOCAL_PLAYER_NAME,
                'Subject': puuid,
                'GameName': _LOCAL_PLAYER_NAME,
                'TagLine': _LOCAL_PLAYER_TAG,
            })
        else:
            results.append({
                'DisplayName': 'Unknown',
                'Subject': puuid,
                'GameName': 'Unknown',
                'TagLine': '0000',
            })
    return results


def local_contracts_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_CONTRACTS: empty contracts/battle pass."""
    return {
        'Version': 0,
        'Subject': puuid,
        'Contracts': [],
        'ProcessedMatches': [],
        'ActiveSpecialContract': '',
        'Missions': [],
        'MissionMetadata': {
            'NPECompleted': False,
            'WeeklyCheckpoint': '0001-01-01T00:00:00Z',
            'WeeklyRefillTime': '0001-01-01T00:00:00Z',
        },
    }


def local_storefront_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_STORE: empty storefront (no daily offers)."""
    return {
        'FeaturedBundle': {
            'Bundle': {
                'ID': str(uuid.uuid5(uuid.NAMESPACE_URL, 'valarchive.local/bundle/empty')),
                'DataAssetID': '',
                'CurrencyID': '',
                'Items': [],
                'DurationRemainingInSeconds': 0,
                'WholesaleOnly': False,
            },
            'Bundles': [],
            'BundleRemainingDurationInSeconds': 0,
        },
        'SkinsPanelLayout': {
            'SingleItemOffers': [],
            'SingleItemOffersRemainingDurationInSeconds': 0,
        },
        'BonusStore': None,
    }


def local_wallet_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_STORE wallet: zero balances in all currencies."""
    # Currency IDs from 1.08 era: VP, Radianite, Free Agents
    return {
        'Balances': {
            '85ad13f7-3d1b-5128-9eb2-7cd8ee0b5741': 0,  # VP
            'e59aa87c-4cbf-517a-5983-6e81511be9b7': 0,  # Radianite Points
            'f08d4ae3-939c-4576-ab26-09ce1f23bb37': 0,  # Free Agents
        },
    }


def local_loadout_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_PERSONALIZATION: default loadout."""
    return {
        'Subject': puuid,
        'Version': 0,
        'Guns': [],
        'Sprays': [],
        'Identity': {
            'PlayerCardID': '',
            'PlayerTitleID': '',
            'AccountLevel': 1,
            'PreferredLevelBorderID': '',
            'HideAccountLevel': False,
        },
        'Incognito': False,
    }


def local_accountxp_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_ACCOUNT_XP: level 1, no XP."""
    return {
        'Version': 0,
        'Subject': puuid,
        'Progress': {
            'Level': 1,
            'XP': 0,
        },
        'History': [],
        'LastTimeGrantedFirstWin': '',
        'NextTimeFirstWinAvailable': '',
    }


def local_restrictions_response() -> dict[str, Any]:
    """SERVICEURL_RESTRICTIONS: no active penalties."""
    return {
        'Penalties': [],
    }


def local_matchhistory_response(puuid: str) -> dict[str, Any]:
    """SERVICEURL_MATCHHISTORY: empty match history."""
    return {
        'Subject': puuid,
        'BeginIndex': 0,
        'EndIndex': 0,
        'Total': 0,
        'History': [],
    }


def local_favorites_response(puuid: str) -> dict[str, Any]:
    """Player favorites: empty."""
    return {
        'Subject': puuid,
        'FavoritedContent': {},
    }


PARTY_PATH_RE = re.compile(rf'^/parties/v1/parties/({_PUUID_SEG})$', re.IGNORECASE)


class ServiceHandler(Handler):
    """v4.7 loopback game-service listener (config + SERVICEURL_* targets).

    No Basic auth: these callers present the synthetic Bearer token, not
    remoting credentials. Every request is recorded, including 501s, so the
    first unimplemented game service after ConfigManager is easy to find.

    v4.7 adds experimental responses for the game services the 1.08 client
    contacts after ConfigManager: session, login queue, content, party,
    pre-game/core-game state, name resolution, contracts, store, MMR,
    personalization, account XP, and restrictions. All fixtures are local-
    only test data.
    """
    server_version = 'V108LocalServices/0.2'

    def _check_bearer(self) -> bool:
        """Accept the synthetic local Bearer token (access token or JWT)."""
        auth = self.headers.get('Authorization', '')
        if not auth.startswith('Bearer '):
            return False
        supplied = auth[7:]
        expected = local_access_token_response()['token']
        if supplied.isascii() and hmac.compare_digest(supplied, expected):
            return True
        # Also accept the JWT from local_client_userinfo_token_response
        try:
            parts = supplied.split('.')
            if len(parts) == 3:
                payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) % 4)))
                if payload.get('iss') == 'valarchive.local' and payload.get('sub') == _LOCAL_PLAYER_ID:
                    return True
        except (ValueError, TypeError, KeyError):
            pass
        return False

    def _read_json_body(self, max_size: int = 65536) -> Any:
        """Read and parse a JSON request body. Returns None on failure."""
        length = self.headers.get('Content-Length', '')
        if not length.isdigit():
            return None
        size = int(length)
        if size > max_size:
            return None
        try:
            raw = self.rfile.read(size)
            return json.loads(raw)
        except (ValueError, UnicodeError, OSError):
            return None

    def handle_request(self):
        endpoint = urlsplit(self.path).path
        label = safe_path(self.path)
        settings = self.server.settings
        status = 501
        response: Any = {'httpStatus': 501, 'errorCode': 'NOT_IMPLEMENTED',
                         'message': 'Local game-service endpoint not implemented yet'}
        extra: dict[str, str] = {}

        # ── infrastructure endpoints (no Bearer required) ──
        if endpoint == '/health' and self.command in ('GET', 'HEAD'):
            status = 200
            response = {'status': 'ok', 'service': 'valorant108-local-services', 'backend_version': BACKEND_VERSION}
        elif CONFIG_PATH_RE.fullmatch(endpoint) and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_game_config_response(settings)

        # ── /userinfo (original v4.6 Bearer-authenticated) ──
        elif endpoint == '/userinfo' and self.command == 'GET':
            scheme, _, supplied = self.headers.get('Authorization', '').partition(' ')
            expected = local_access_token_response()['token']
            if scheme.lower() == 'bearer' and supplied.isascii() and hmac.compare_digest(supplied, expected):
                status = 200
                response = json.loads(local_userinfo_response()['userInfo'])
            else:
                status = 401
                response = {'error': 'invalid_token'}
                extra['WWW-Authenticate'] = 'Bearer'

        # ── SERVICEURL_SESSION ──
        elif (m := SESSION_PATH_RE.match(endpoint)):
            puuid = m.group(1) or _LOCAL_PLAYER_ID
            suffix = m.group(2)
            if self.command == 'POST' and not m.group(1):
                # POST /session/v1/sessions — create session
                body = self._read_json_body()
                status = 200
                response = local_session_response(puuid)
                LOG.info('[services] Session created for %s (OFFLINE FIXTURE)', puuid[:8])
            elif self.command in ('GET', 'HEAD') and m.group(1) and not suffix:
                # GET /session/v1/sessions/{puuid}
                status = 200
                response = local_session_response(puuid)
            elif self.command == 'DELETE' and suffix == 'disconnect':
                # DELETE /session/v1/sessions/{puuid}/disconnect
                status = 204
                response = None
                LOG.info('[services] Session disconnect for %s', puuid[:8])
            elif self.command in ('PUT', 'POST') and m.group(1) and suffix == 'heartbeat':
                # PUT/POST /session/v1/sessions/{puuid}/heartbeat
                body = self._read_json_body()
                status = 200
                response = local_session_response(puuid)
            elif self.command in ('GET', 'HEAD') and not m.group(1):
                # GET /session/v1/sessions — list sessions
                status = 200
                response = [local_session_response()]
            else:
                status = 200
                response = local_session_response(puuid)

        # ── SERVICEURL_LOGINQUEUE ──
        elif LOGINQUEUE_RE.match(endpoint) and self.command == 'POST':
            body = self._read_json_body()
            status = 200
            response = local_loginqueue_response()
            LOG.info('[services] Login queue pass-through (OFFLINE)')

        # ── SERVICEURL_CONTENT ──
        elif endpoint.startswith('/content-service/') and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_content_response()

        # ── SERVICEURL_PARTY ──
        elif (m := PARTY_PLAYER_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_party_player_response(puuid)
        elif (m := PARTY_PATH_RE.match(endpoint)) and self.command in ('GET', 'HEAD'):
            status = 200
            response = local_party_response(_LOCAL_PLAYER_ID)
        elif endpoint == '/parties/v1/players/joinreturningplayer' and self.command == 'POST':
            status = 200
            response = local_party_response(_LOCAL_PLAYER_ID)

        # ── SERVICEURL_PREGAME ──
        elif (m := PREGAME_PLAYER_RE.match(endpoint)):
            puuid = m.group(1)
            status = 404
            response = local_pregame_not_found(puuid)

        # ── SERVICEURL_COREGAME ──
        elif (m := COREGAME_PLAYER_RE.match(endpoint)):
            puuid = m.group(1)
            status = 404
            response = local_coregame_not_found(puuid)

        # ── SERVICEURL_MMR ──
        elif (m := MMR_PLAYER_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_mmr_response(puuid)

        # ── SERVICEURL_NAME ──
        elif endpoint == '/name-service/v2/players' and self.command == 'PUT':
            body = self._read_json_body()
            puuids = body if isinstance(body, list) else [_LOCAL_PLAYER_ID]
            status = 200
            response = local_name_response(puuids)

        # ── SERVICEURL_CONTRACTS ──
        elif (m := CONTRACTS_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_contracts_response(puuid)

        # ── SERVICEURL_STORE ──
        elif (m := STOREFRONT_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_storefront_response(puuid)
        elif (m := WALLET_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_wallet_response(puuid)
        elif endpoint == '/store/v1/offers/' and self.command in ('GET', 'HEAD'):
            status = 200
            response = {'Offers': [], 'UpgradeCurrencyOffers': []}

        # ── SERVICEURL_PERSONALIZATION ──
        elif (m := LOADOUT_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_loadout_response(puuid)

        # ── SERVICEURL_ACCOUNT_XP ──
        elif (m := ACCOUNTXP_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_accountxp_response(puuid)

        # ── SERVICEURL_RESTRICTIONS ──
        elif RESTRICTIONS_RE.match(endpoint):
            status = 200
            response = local_restrictions_response()

        # ── SERVICEURL_MATCHHISTORY ──
        elif (m := MATCHHISTORY_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_matchhistory_response(puuid)

        # ── SERVICEURL_MATCHDETAILS ──
        # No match details in an offline backend.

        # ── SERVICEURL_LATENCY ──
        elif endpoint.startswith('/latency/') and self.command in ('GET', 'HEAD', 'POST'):
            # Latency/ping service: return empty game pod list
            status = 200
            response = {}

        # ── SERVICEURL_PLAYERFEEDBACK ──
        elif endpoint.startswith('/feedback/') and self.command in ('GET', 'HEAD', 'POST'):
            status = 200
            response = {}

        # ── SERVICEURL_AGGSTATS ──
        elif endpoint.startswith('/agg-stats/') and self.command in ('GET', 'HEAD'):
            status = 200
            response = {}

        # ── Favorites (sometimes requested) ──
        elif (m := FAVORITES_RE.match(endpoint)):
            puuid = m.group(1)
            status = 200
            response = local_favorites_response(puuid)

        # ── Catch-all for other contract-definitions ──
        elif endpoint == '/contract-definitions/v3/item-upgrades' and self.command in ('GET', 'HEAD'):
            status = 200
            response = {'Definitions': []}
        elif endpoint.startswith('/contract-definitions/') and self.command in ('GET', 'HEAD'):
            status = 200
            response = {'Definitions': []}

        # Unknown calls remain visible as 501s.
        if status == 204:
            self.send_empty(status)
        else:
            self.send_json(status, response, extra)
        host = re.sub(r'[^a-zA-Z0-9.:-]', '?', self.headers.get('Host', ''))[:80]
        self.server.record({
            'at': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
            'listener': 'service',
            'host': host,
            'method': self.command,
            'path': label,
            'status': status,
        })
        LOG.info('[services] %s %s -> %s', self.command, label, status)

    do_GET = handle_request
    do_HEAD = handle_request
    do_POST = handle_request
    do_PUT = handle_request
    do_PATCH = handle_request
    do_DELETE = handle_request


def main():
    parser = argparse.ArgumentParser(description='VALORANT 1.08 loopback-only Riot Client endpoint probe')
    parser.add_argument('--settings', type=Path, default=SETTINGS_FILE)
    parser.add_argument('--locale-fixture', choices=LOCALE_FIXTURE_CHOICES, default=None,
                        help='Experimental available-locales response shape. Default array.')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s %(message)s', datefmt='%H:%M:%S')
    cfg = load_settings(args.settings)
    if args.locale_fixture is not None:
        cfg['locale_fixture'] = args.locale_fixture  # run-only override, no file writes
    fixture = cfg.get('locale_fixture', 'array')
    if fixture not in LOCALE_FIXTURE_CHOICES:
        parser.error('Unsupported locale_fixture in settings.json')
    LOG_DIR.mkdir(exist_ok=True)
    cert_file, key_file = ensure_certificate()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_file), str(key_file))
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert((CERT_DIR / 'valarchive-server.crt').read_text(encoding='ascii'))).hexdigest()
    port = cfg['listen_port']
    crl_server = ThreadingHTTPServer(('127.0.0.1', CRL_PORT), CrlHandler)
    crl_server.daemon_threads = True
    thread = threading.Thread(target=crl_server.serve_forever, kwargs={'poll_interval': 0.2}, daemon=True)
    thread.start()
    service_server = None
    try:
        server = LocalServer(('127.0.0.1', port), Handler, cfg, context, LOG_DIR / 'requests.jsonl')
        service_server = LocalServer(('127.0.0.1', cfg['service_port']), ServiceHandler, cfg, context,
                                     LOG_DIR / 'requests.jsonl')
    except BaseException:
        crl_server.shutdown()
        crl_server.server_close()
        raise
    threading.Thread(target=service_server.serve_forever, kwargs={'poll_interval': 0.2}, daemon=True).start()

    # v4.8: config-endpoint listener on the loopback alias 127.0.0.2:443.
    # Serves GET /v1/config/na for https://shared.valarchive.a.pvp.net so the
    # 1.08 binary's -config-endpoint validation passes and the Collapsed map
    # (SERVICEURL_* -> 127.0.0.1:8890) actually reaches the client. Reuses
    # ServiceHandler, which answers /v1/config/* and /health without auth.
    # Non-fatal: if 127.0.0.2:443 can't be bound (already in use, or the alias
    # is unavailable), the backend still serves 8888/8890 for diagnostics.
    config_server = None
    try:
        config_server = LocalServer((CONFIG_ENDPOINT_IP, CONFIG_ENDPOINT_PORT), ServiceHandler, cfg, context,
                                    LOG_DIR / 'requests.jsonl')
    except OSError as exc:
        LOG.warning('Config-endpoint listener NOT started on %s:%s (%s). '
                    'The game cannot fetch config until this binds; run the launcher as Administrator '
                    'and make sure nothing else holds that address.',
                    CONFIG_ENDPOINT_IP, CONFIG_ENDPOINT_PORT, exc)
    if config_server is not None:
        threading.Thread(target=config_server.serve_forever, kwargs={'poll_interval': 0.2}, daemon=True).start()
    LOG.info('VALORANT 1.08 local backend v%s (config + game-service listener)', BACKEND_VERSION)
    keys = config_service_keys(cfg)
    LOG.info('Game services + config at https://127.0.0.1:%s (no Basic auth)', cfg['service_port'])
    if config_server is not None:
        LOG.info('Config-endpoint listener at https://%s:%s  (host %s -> this alias)',
                 CONFIG_ENDPOINT_IP, CONFIG_ENDPOINT_PORT, CONFIG_ENDPOINT_HOST)
        LOG.info('Launch the client with -config-endpoint=https://%s', CONFIG_ENDPOINT_HOST)
    LOG.info('Config Collapsed advertises %d SERVICEURL_* keys (source: %s)', len(keys),
             'settings.json' if cfg.get('config_service_keys') else
             (CONFIG_KEYS_FILE.name if CONFIG_KEYS_FILE.is_file() else 'built-in defaults'))
    LOG.info('Available-locales fixture profile (experimental): %s', fixture)
    LOG.info('Listening at https://127.0.0.1:%s (HTTPS)', port)
    LOG.info('Serving CA issuer and signed CRL at http://127.0.0.1:%s (local only)', CRL_PORT)
    LOG.info('Local server certificate SHA256: %s', fp)
    root_fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert((CERT_DIR / 'valarchive-root.crt').read_text(encoding='ascii'))).hexdigest()
    LOG.info('Local CA certificate SHA256: %s', root_fp)
    LOG.info('CA is NOT installed automatically. Optional CurrentUser trust via Trust-LocalCA.ps1.')
    LOG.info('Sanitized HTTP and WAMP diagnostics logged at %s', server.logs_path)
    LOG.info('Use another terminal to launch the archived VALORANT client. Ctrl+C exits.')
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        LOG.info('Shutting down')
    finally:
        server.server_close()
        service_server.shutdown()
        service_server.server_close()
        if config_server is not None:
            config_server.shutdown()
            config_server.server_close()
        crl_server.shutdown()
        crl_server.server_close()


if __name__ == '__main__':
    main()
