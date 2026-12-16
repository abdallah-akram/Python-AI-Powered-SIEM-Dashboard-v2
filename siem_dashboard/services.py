"""Part B service adapters: normalize -> detect, SIEM-side only.

Confirmed production stack (owner voice notes, 2026-12-16): Next.js
frontend, Hasura GraphQL + PostgreSQL, Studio product, AWS S3, Paymob
payment gateway, ElevenLabs TTS, RunPod GPU STT server. Nothing here
connects to production: adapters accept log-shaped events through the
existing signed ingest contract and run on synthetic fixtures until the
owner enables each source (see docs/PARTB_INTEGRATION.md).

Safety rules enforced here, before storage:
- GraphQL variables, raw queries, API keys, card data/PAN and webhook
  secrets are never stored. Only operation name/type, fingerprints,
  hashes, buckets and verdicts survive normalization.
- Paymob HMAC verification happens in their backend/connector with the
  secret in env/secret manager; the SIEM receives only the verdict.
- Identifiers (transaction ids, object keys, job ids) are hashed.
"""
import hashlib
import re

# key -> (display name, simple explanation, priority note)
SERVICES = {
    'nextjs': ('Next.js frontend',
               'pages, logins and API calls from the Studio web app'),
    'hasura': ('Hasura GraphQL',
               'GraphQL operations, permissions and admin actions'),
    'postgresql': ('PostgreSQL',
                   'database logins, roles, schema changes and exports'),
    's3': ('AWS S3',
           'file reads, writes, deletes and bucket policy changes'),
    'paymob': ('Paymob payments',
               'payment webhooks, failures, refunds and voids'),
    'elevenlabs': ('ElevenLabs TTS',
                   'text-to-speech API errors, quota and usage cost'),
    'runpod': ('RunPod GPU STT',
               'speech-to-text GPU health, queue, jobs and cost'),
}
SERVICE_KEYS = tuple(SERVICES)

# Event types per service. Existing Part A types keep working; a sender
# may also set "service" explicitly on generic http/login/db events.
SERVICE_EVENT_TYPES = {
    'nextjs': {'nextjs_error', 'nextjs_auth_failed'},
    'hasura': {'hasura_operation', 'hasura_auth_failed',
               'hasura_permission_denied', 'hasura_introspection',
               'hasura_admin_event', 'hasura_error'},
    'postgresql': {'db_connection_failed', 'db_long_query',
                   'db_lock_wait', 'db_replication_lag'},
    's3': {'s3_object_access', 's3_policy_change', 's3_access_denied'},
    'paymob': {'paymob_webhook', 'paymob_payment', 'paymob_refund',
               'paymob_void'},
    'elevenlabs': {'elevenlabs_api', 'elevenlabs_usage'},
    'runpod': {'runpod_health', 'runpod_job', 'runpod_auth_failed'},
}
ALL_SERVICE_EVENT_TYPES = set().union(*SERVICE_EVENT_TYPES.values())

# Generic Part A types mapped to a service when the sender omits it.
_INFERRED = {}
for _t in ('db_login_failed', 'db_grant', 'db_revoke', 'db_drop',
           'db_alter', 'db_bulk_export', 'db_query',
           'db_injection_pattern', 'honeytoken_access'):
    _INFERRED[_t] = 'postgresql'
for _t in ('http_request', 'page_view', 'login_success', 'login_failed',
           'privilege_change', 'data_export'):
    _INFERRED[_t] = 'nextjs'

_SAFE_NAME = re.compile(r'[^A-Za-z0-9_.\- ]')
_OPERATION_TYPES = {'query', 'mutation', 'subscription'}
_METRIC_NAMES = {
    'query_depth', 'query_complexity', 'query_cost', 'rows_returned',
    'lock_wait_ms', 'replication_lag_s', 'amount_minor', 'characters',
    'cost_usd', 'gpu_util_pct', 'gpu_temp_c', 'gpu_memory_pct',
    'queue_depth', 'cost_per_hour_usd', 'bytes_out', 'duration_ms',
}
# Fields that must never be stored even if a sender includes them.
_DROPPED_FIELDS = (
    'variables', 'query', 'graphql_query', 'admin_secret', 'api_key',
    'secret', 'password', 'token', 'card_number', 'pan', 'cvv',
    'card', 'hmac', 'signature', 'webhook_secret', 'authorization',
)


def _hash(value):
    return hashlib.sha256(str(value).encode()).hexdigest()[:24]


def _safe_name(value, limit=128):
    return _SAFE_NAME.sub('', str(value or ''))[:limit].strip()


def _number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def amount_bucket(amount_minor):
    """Bucket a payment amount; the exact amount is never stored."""
    if amount_minor is None:
        return ''
    for limit, label in ((1_000, 'under_10'), (10_000, '10_to_100'),
                         (100_000, '100_to_1k'),
                         (1_000_000, '1k_to_10k')):
        if amount_minor < limit:
            return label
    return 'over_10k'


def infer_service(payload):
    service = str(payload.get('service', '')).lower().strip()
    if service in SERVICES:
        return service
    event_type = str(payload.get('event_type', ''))
    for key, types in SERVICE_EVENT_TYPES.items():
        if event_type in types:
            return key
    return _INFERRED.get(event_type, '')


def normalize_service(payload):
    """Return safe, storable service fields for one ingest payload.

    Runs on the raw payload (before redaction) but only ever returns
    whitelisted names, hashes, buckets and bounded numbers.
    """
    service = infer_service(payload)
    operation = _safe_name(payload.get('operation_name')
                           or payload.get('operation')
                           or payload.get('action') or '')
    operation_type = str(payload.get('operation_type', '')).lower()
    if operation_type not in _OPERATION_TYPES:
        operation_type = ''
    # Resource: bucket/table/endpoint name is operational, not secret;
    # object keys / transaction ids / job ids are hashed only.
    resource_name = _safe_name(payload.get('bucket')
                               or payload.get('resource_name')
                               or payload.get('table_name') or '')
    resource_id = (payload.get('transaction_id')
                   or payload.get('object_key')
                   or payload.get('job_id')
                   or payload.get('resource_id') or '')
    metric_name = str(payload.get('metric_name', '')).lower()
    metric_value = _number(payload.get('metric_value'))
    if metric_name not in _METRIC_NAMES:
        # Convenience fields map onto the metric pair.
        for field in ('query_depth', 'query_complexity', 'query_cost',
                      'lock_wait_ms', 'replication_lag_s', 'characters',
                      'cost_usd', 'gpu_util_pct', 'gpu_temp_c',
                      'gpu_memory_pct', 'queue_depth',
                      'cost_per_hour_usd'):
            value = _number(payload.get(field))
            if value is not None:
                metric_name, metric_value = field, value
                break
        else:
            metric_name, metric_value = '', None
    if metric_value is not None:
        metric_value = max(-1e9, min(1e9, metric_value))
    amount = _number(payload.get('amount_minor'))
    if amount is None and metric_name == 'amount_minor':
        amount = metric_value
    fingerprint_src = payload.get('operation_fingerprint') \
        or payload.get('query_fingerprint') or ''
    return {
        'service': service,
        'service_operation': operation,
        'operation_type': operation_type,
        'resource_name': resource_name,
        'resource_hash': _hash(resource_id) if resource_id else '',
        'metric_name': metric_name,
        'metric_value': metric_value,
        'amount_bucket': amount_bucket(amount),
        'operation_fingerprint': _hash(fingerprint_src)
        if fingerprint_src else '',
    }
