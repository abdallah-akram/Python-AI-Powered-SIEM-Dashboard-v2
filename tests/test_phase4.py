"""Phase 4 geo/ASN enrichment + reputation tests.

No real external lookup or download ever happens: MMDB fixtures are
generated in test setup by the tiny writer below (the maxminddb
library is a reader only, it ships no writer), and every network
path uses an injected fake transport. The generated fixture is a
real MMDB file read back through maxminddb, not a reader stub.
"""
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
import struct
import sys
import tarfile
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import create_app, detection, enrich, notify  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402
from siem_dashboard.cli import main as cli_main  # noqa: E402

PW = 'Synthetic-Phase4-123!'
_HASH = generate_password_hash(PW)
NOW = datetime.now(timezone.utc)


# ------------------------------------------------------- MMDB fixture
def _ctrl(type_num, size):
    if size < 29:
        return bytes([(type_num << 5) | size])
    return bytes([(type_num << 5) | 29, size - 29])


def _enc(value):
    if isinstance(value, dict):
        out = _ctrl(7, len(value))
        for key, item in value.items():
            out += _enc(key) + _enc(item)
        return out
    if isinstance(value, list):
        out = bytes([len(value), 4])  # extended type 11 = array
        for item in value:
            out += _enc(item)
        return out
    if isinstance(value, bool):
        return bytes([1 if value else 0, 7])  # extended 14 = boolean
    if isinstance(value, str):
        data = value.encode()
        return _ctrl(2, len(data)) + data
    if isinstance(value, float):
        return bytes([(3 << 5) | 8]) + struct.pack('!d', value)
    if isinstance(value, int):
        size = max(1, (value.bit_length() + 7) // 8)
        data = value.to_bytes(size, 'big')
        if value < 2 ** 32:
            return bytes([(6 << 5) | size]) + data  # uint32
        return bytes([size, 2]) + data  # extended 9 = uint64
    raise TypeError(type(value))


def write_mmdb(path, networks, database_type='GeoLite2-City'):
    """Write a tiny valid MMDB (ip_version 6, 24-bit records).

    ``networks`` is a list of (CIDR, record-dict); prefixes must not
    be ancestors of one another (true for the fixtures here)."""
    records, nodes = [], [[None, None]]
    for cidr, record in networks:
        network = ipaddress.ip_network(cidr)
        if network.version == 4:
            bits = [0] * 96 + [int(b) for b in
                                f'{int(network.network_address):032b}']
            prefix = 96 + network.prefixlen
        else:
            bits = [int(b) for b in
                    f'{int(network.network_address):0128b}']
            prefix = network.prefixlen
        records.append(record)
        node = 0
        for depth, bit in enumerate(bits[:prefix]):
            if depth == prefix - 1:
                assert nodes[node][bit] is None
                nodes[node][bit] = ('data', len(records) - 1)
            else:
                child = nodes[node][bit]
                if child is None:
                    child = ('node', len(nodes))
                    nodes[node][bit] = child
                    nodes.append([None, None])
                assert child[0] == 'node'
                node = child[1]
    data_section, offsets = b'', []
    for record in records:
        offsets.append(len(data_section))
        data_section += _enc(record)
    node_count = len(nodes)
    tree = b''
    for left, right in nodes:
        for child in (left, right):
            if child is None:
                value = node_count
            elif child[0] == 'node':
                value = child[1]
            else:
                value = node_count + 16 + offsets[child[1]]
            tree += value.to_bytes(3, 'big')
    # Metadata integer types are exact in the format (the C reader
    # rejects substitutes): uint16 / uint32 / uint128 as below.
    def uint16(v):
        data = v.to_bytes(max(1, (v.bit_length() + 7) // 8), 'big')
        return bytes([(5 << 5) | len(data)]) + data

    def uint32(v):
        data = v.to_bytes(max(1, (v.bit_length() + 7) // 8), 'big')
        return bytes([(6 << 5) | len(data)]) + data

    def uint128(v):
        return bytes([16, 3]) + v.to_bytes(16, 'big')

    metadata = _ctrl(7, 9) + b''.join([
        _enc('binary_format_major_version'), uint16(2),
        _enc('binary_format_minor_version'), uint16(0),
        _enc('build_epoch'), uint128(1766000000),
        _enc('database_type'), _enc(database_type),
        _enc('description'), _enc({'en': 'Synthetic test fixture'}),
        _enc('ip_version'), uint16(6),
        _enc('languages'), _enc(['en']),
        _enc('node_count'), uint32(node_count),
        _enc('record_size'), uint16(24),
    ])
    with open(path, 'wb') as fh:
        fh.write(tree + b'\x00' * 16 + data_section
                 + b'\xab\xcd\xefMaxMind.com' + metadata)


CITY_NETWORKS = [
    ('41.32.0.0/24', {  # EG, Cairo-ish, residential ISP
        'country': {'iso_code': 'EG'},
        'location': {'latitude': 30.044, 'longitude': 31.236},
        'traits': {'autonomous_system_number': 8452,
                   'autonomous_system_organization': 'Example Telecom'}}),
    ('45.33.32.0/24', {  # US, New York-ish, hosting network
        'country': {'iso_code': 'US'},
        'location': {'latitude': 40.713, 'longitude': -74.006},
        'traits': {'autonomous_system_number': 63949,
                   'autonomous_system_organization':
                       'Example Hosting Network'}}),
    ('9.9.9.0/24', {  # DE, no traits: ASN comes from the ASN file
        'country': {'iso_code': 'DE'},
        'location': {'latitude': 50.111, 'longitude': 8.682}}),
    ('8.8.8.0/24', {  # US west, cloud network
        'country': {'iso_code': 'US'},
        'location': {'latitude': 37.423, 'longitude': -122.083},
        'traits': {'autonomous_system_number': 15169,
                   'autonomous_system_organization':
                       'Example Cloud Hosting'}}),
]
ASN_NETWORKS = [  # flat record shape (other MMDB providers)
    ('9.9.9.0/24', {'asn': 'AS3320',
                    'organization': 'Example Telecom DE'}),
    ('41.32.0.0/24', {'asn': 8452, 'asn_org': 'Example Telecom'}),
]


class Phase4Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = self.tmp.name
        self.db = os.path.join(self.data_dir, 'test.db')
        self.geo_dir = os.path.join(self.data_dir, 'geoip')
        os.makedirs(self.geo_dir)
        self.city_db = os.path.join(self.geo_dir, 'city.mmdb')
        self.asn_db = os.path.join(self.geo_dir, 'asn.mmdb')
        write_mmdb(self.city_db, CITY_NETWORKS)
        write_mmdb(self.asn_db, ASN_NETWORKS,
                   database_type='GeoLite2-ASN')
        self.app = create_app({
            'DB_PATH': self.db, 'DATA_DIR': self.data_dir,
            'SECRET_KEY': 't', 'TESTING': True})
        self.cfg = enrich.resolve_config({'DATA_DIR': self.data_dir})
        c = dbmod.connect(self.db)
        self.users = {}
        for name, role in (('admin', 'Admin'),
                           ('analyst_a', 'Analyst'),
                           ('analyst_b', 'Analyst'),
                           ('viewer_a', 'Viewer')):
            cur = c.execute(
                'INSERT INTO users(username,password_hash,role,'
                'created_at) VALUES(?,?,?,?)',
                (name, _HASH, role, dbmod.now_iso()))
            self.users[name] = cur.lastrowid
        self.targets, self.keys = {}, {}
        for name in ('AlphaSite', 'BetaSite'):
            secret, salt = 'secret-' + name, 'salt-' + name
            key_id = 'key' + name[:5].lower()
            cur = c.execute(
                'INSERT INTO targets(name,url,key_id,key_salt,'
                'key_hash,created_at) VALUES(?,?,?,?,?,?)',
                (name, 'https://example.invalid', key_id, salt,
                 hashlib.sha256((salt + secret).encode()).hexdigest(),
                 dbmod.now_iso()))
            self.targets[name] = cur.lastrowid
            self.keys[name] = f'{key_id}.{secret}'
        for user, target in (('analyst_a', 'AlphaSite'),
                             ('viewer_a', 'AlphaSite'),
                             ('analyst_b', 'BetaSite')):
            scopemod.grant(c, self.users[user], self.targets[target],
                           'admin', dbmod.now_iso())
        c.commit()
        c.close()
        self._event_seq = 0

    def tearDown(self):
        enrich._reader_cache.clear()
        self.tmp.cleanup()

    # helpers -------------------------------------------------------
    def conn(self):
        return dbmod.connect(self.db)

    def client_for(self, username):
        client = self.app.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess['csrf']
        resp = client.post('/login', data={
            'username': username, 'password': PW, 'csrf_token': token})
        self.assertEqual(resp.status_code, 302, username)
        return client

    def csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    def ingest(self, event_type='login_success', username='alice',
               source_ip='41.32.0.10', target='AlphaSite', **extra):
        self._event_seq += 1
        payload = {'event_id': f'evt-{self._event_seq}-{time.time_ns()}',
                   'event_type': event_type, 'username': username,
                   'source_ip': source_ip, **extra}
        body = json.dumps(payload).encode()
        api_key = self.keys[target]
        timestamp = str(int(time.time()))
        signature = hmac.new(api_key.encode(),
                             timestamp.encode() + b'.' + body,
                             hashlib.sha256).hexdigest()
        return self.app.test_client().post(
            '/api/v2/ingest', data=body, headers={
                'X-API-Key': api_key, 'X-Timestamp': timestamp,
                'X-Signature': signature,
                'Content-Type': 'application/json'})

    def add_prior_login(self, username, received_at, country, asn,
                        lat=None, lon=None, ip='41.32.0.10',
                        target='AlphaSite', hosting=0):
        self._event_seq += 1
        c = self.conn()
        try:
            c.execute(
                'INSERT INTO events(event_id,target_id,ts,received_at,'
                'username,source_ip,event_type,geo_country,geo_asn,'
                'geo_asn_org,geo_is_hosting,geo_lat,geo_lon) '
                'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (f'prior-{self._event_seq}-{time.time_ns()}',
                 self.targets[target],
                 received_at.isoformat(timespec='seconds'),
                 received_at.isoformat(timespec='seconds'),
                 username, ip, 'login_success', country, asn,
                 'Example Telecom', hosting, lat, lon))
            c.commit()
        finally:
            c.close()

    def rule_hits(self, rule_id=None):
        c = self.conn()
        try:
            sql = 'SELECT * FROM rule_hits'
            params = []
            if rule_id:
                sql += ' WHERE rule_id=?'
                params.append(rule_id)
            return [dict(r) for r in c.execute(sql, params)]
        finally:
            c.close()

    def incidents(self, title_like=None):
        c = self.conn()
        try:
            sql = 'SELECT * FROM incidents'
            params = []
            if title_like:
                sql += ' WHERE title LIKE ?'
                params.append(f'%{title_like}%')
            return [dict(r) for r in c.execute(sql, params)]
        finally:
            c.close()

    # MMDB enrichment ------------------------------------------------
    def test_mmdb_fixture_country_precision_and_cache(self):
        c = self.conn()
        calls = []
        real = enrich._lookup_files

        def counting(ip, cfg):
            calls.append(ip)
            return real(ip, cfg)

        with mock.patch.object(enrich, '_lookup_files', counting):
            first = enrich.enrich_ip(c, '41.32.0.10', self.cfg)
            c.commit()
            second = enrich.enrich_ip(c, '41.32.0.10', self.cfg)
        self.assertEqual(first['country_code'], 'EG')
        self.assertEqual(first['asn'], 8452)
        self.assertFalse(first['is_hosting'])
        # Country precision: coordinates never stored or returned.
        self.assertIsNone(first['latitude'])
        self.assertEqual(second, first)
        self.assertEqual(len(calls), 1)  # second answer from cache
        row = c.execute('SELECT * FROM ip_enrichment').fetchone()
        self.assertIsNone(row['latitude'])
        c.close()

    def test_city_precision_rounded_and_cache_upgrade(self):
        c = self.conn()
        enrich.enrich_ip(c, '41.32.0.10', self.cfg)  # country first
        c.commit()
        city_cfg = enrich.resolve_config(
            {'DATA_DIR': self.data_dir, 'SIEM_GEO_PRECISION': 'city'})
        result = enrich.enrich_ip(c, '41.32.0.10', city_cfg)
        c.commit()
        # Country cache row cannot serve city precision: re-lookup.
        self.assertEqual(result['latitude'], 30.04)
        self.assertEqual(result['longitude'], 31.24)
        c.close()

    def test_asn_file_flat_format_merges(self):
        c = self.conn()
        result = enrich.enrich_ip(c, '9.9.9.10', self.cfg)
        self.assertEqual(result['country_code'], 'DE')
        self.assertEqual(result['asn'], 3320)
        self.assertEqual(result['asn_org'], 'Example Telecom DE')
        c.close()

    def test_flat_city_format(self):
        flat = os.path.join(self.geo_dir, 'flat.mmdb')
        write_mmdb(flat, [('193.0.0.0/24', {
            'country_code': 'FR', 'latitude': 48.857,
            'longitude': 2.352,
            'asn': {'asn': 12322, 'organization': 'Example ISP'}})],
            database_type='Other-City')
        cfg = enrich.resolve_config(
            {'DATA_DIR': self.data_dir, 'SIEM_GEOIP_CITY_DB': flat,
             'SIEM_GEOIP_ASN_DB': os.path.join(self.geo_dir, 'nope'),
             'SIEM_GEO_PRECISION': 'city'})
        c = self.conn()
        result = enrich.enrich_ip(c, '193.0.0.10', cfg)
        self.assertEqual(result['country_code'], 'FR')
        self.assertEqual(result['asn'], 12322)
        self.assertEqual(result['latitude'], 48.86)
        self.assertEqual(enrich.attribution(cfg), '')
        c.close()

    def test_negative_cache_and_expiry(self):
        c = self.conn()
        result = enrich.enrich_ip(c, '77.77.77.77', self.cfg, now=NOW)
        c.commit()
        self.assertEqual(result['country_code'], '')
        row = c.execute('SELECT * FROM ip_enrichment').fetchone()
        expires = enrich._parse_iso(row['expires_at'])
        self.assertAlmostEqual(
            (expires - NOW).total_seconds(), 24 * 3600, delta=120)
        c.close()

    def test_private_reserved_never_looked_up(self):
        c = self.conn()
        for ip in ('10.0.0.5', '192.168.1.5', '127.0.0.1', '::1',
                   '169.254.1.1', '192.0.2.10', 'not-an-ip', ''):
            self.assertIsNone(enrich.enrich_ip(c, ip, self.cfg), ip)
            self.assertEqual(
                enrich.reputation_for_ip(c, ip, self.cfg), [], ip)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM ip_enrichment').fetchone()['n'], 0)
        c.close()

    def test_absent_and_corrupt_files_degrade_ingest_ok(self):
        os.remove(self.city_db)
        with open(self.asn_db, 'wb') as fh:
            fh.write(b'not a database')
        enrich._reader_cache.clear()
        resp = self.ingest()
        self.assertEqual(resp.status_code, 202)
        c = self.conn()
        event = c.execute('SELECT * FROM events').fetchone()
        self.assertEqual(event['geo_country'], '')
        self.assertFalse(enrich.status(c, self.cfg)['available'])
        c.close()

    def test_ingest_stores_geo_columns(self):
        resp = self.ingest(source_ip='45.33.32.10')
        self.assertEqual(resp.status_code, 202)
        c = self.conn()
        event = c.execute('SELECT * FROM events').fetchone()
        self.assertEqual(event['geo_country'], 'US')
        self.assertEqual(event['geo_asn'], 63949)
        self.assertEqual(event['geo_is_hosting'], 1)
        self.assertIsNone(event['geo_lat'])  # country precision
        c.close()

    def test_attribution_footer_only_when_database_used(self):
        client = self.client_for('admin')
        page = client.get('/enrichment').get_data(as_text=True)
        self.assertIn('GeoLite2 data created by', page)
        os.remove(self.city_db)
        os.remove(self.asn_db)
        enrich._reader_cache.clear()
        page = client.get('/enrichment').get_data(as_text=True)
        self.assertNotIn('GeoLite2 data created by', page)
        self.assertIn('enrichment unavailable', page)

    # geoip-update ---------------------------------------------------
    def _tar_gz(self, name, data):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz') as tar:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    def test_geoip_update_fake_transport_atomic_and_secret_free(self):
        with open(self.city_db, 'rb') as fh:
            city_bytes = fh.read()
        with open(self.asn_db, 'rb') as fh:
            asn_bytes = fh.read()
        stale_copy = os.path.join(self.geo_dir, 'city.mmdb.bak')
        with open(stale_copy, 'wb') as fh:
            fh.write(b'old licensed copy')
        seen = []

        def transport(url, headers, timeout):
            seen.append((url, headers))
            if 'City' in url:
                return 200, self._tar_gz('GeoLite2-City.mmdb',
                                         city_bytes)
            return 200, self._tar_gz('GeoLite2-ASN.mmdb', asn_bytes)

        result = enrich.geoip_update(
            self.cfg, transport=transport, account_id='12345',
            license_key='synthetic-license-key')
        self.assertEqual(result['city']['database_type'],
                         'GeoLite2-City')
        self.assertFalse(os.path.exists(stale_copy))  # old copy gone
        expected = 'Basic ' + base64.b64encode(
            b'12345:synthetic-license-key').decode()
        self.assertTrue(all(h['Authorization'] == expected
                            for _u, h in seen))
        self.assertNotIn('synthetic-license-key', json.dumps(result))
        with self.assertRaises(enrich.EnrichError):
            enrich.geoip_update(self.cfg, transport=transport,
                                account_id='', license_key='')

    def test_geoip_update_bad_archive_keeps_current(self):
        with open(self.city_db, 'rb') as fh:
            before = fh.read()

        def transport(url, headers, timeout):
            return 200, b'not an archive'

        with self.assertRaises(enrich.EnrichError):
            enrich.geoip_update(self.cfg, transport=transport,
                                account_id='1', license_key='k')
        with open(self.city_db, 'rb') as fh:
            self.assertEqual(fh.read(), before)

    def test_stale_database_status_and_ops_alert_dedup(self):
        old = time.time() - 20 * 86400
        os.utime(self.city_db, (old, old))
        key = notify.generate_key()
        cfg = notify.resolve_config({
            'TESTING': True, 'SIEM_ENCRYPTION_KEY': key})
        c = self.conn()
        notify.create_channel(
            c, target_id=None, kind='webhook',
            config={'name': 'ops', 'url': 'https://example.com/hook'},
            min_severity='medium', created_by='admin', cfg=cfg)
        c.commit()
        info = enrich.status(c, self.cfg)
        self.assertTrue(info['stale'])
        self.assertGreater(info['city_db']['age_days'], 14)
        first = enrich.check_geoip_age(c, self.cfg, now=NOW)
        c.commit()
        second = enrich.check_geoip_age(c, self.cfg, now=NOW)
        c.commit()
        self.assertEqual(len(first), 1)
        self.assertEqual(second, [])  # deduped
        row = c.execute('SELECT * FROM notification_outbox').fetchone()
        self.assertEqual(row['event_kind'], 'geoip_stale')
        c.close()

    # geo rules ------------------------------------------------------
    def test_haversine_math(self):
        # Cairo -> New York is roughly 9,000 km.
        distance = enrich.haversine_km(30.04, 31.24, 40.71, -74.01)
        self.assertTrue(8500 < distance < 9500, distance)
        self.assertAlmostEqual(
            enrich.haversine_km(30.04, 31.24, 30.04, 31.24), 0.0)

    def test_impossible_travel_monitor_then_promoted(self):
        # City precision so coordinates exist on the current event.
        enrich.set_runtime_config({
            'DATA_DIR': self.data_dir, 'SIEM_GEO_PRECISION': 'city'})
        try:
            self.add_prior_login(
                'alice', NOW - timedelta(minutes=30), 'EG', 8452,
                lat=30.04, lon=31.24)
            resp = self.ingest(username='alice',
                               source_ip='45.33.32.10')
            self.assertEqual(resp.status_code, 202)
            hits = self.rule_hits('impossible_travel')
            self.assertEqual(len(hits), 1)  # shadow hit...
            self.assertEqual(self.incidents('Impossible travel'), [])
            # Promote (monitor period long past) and repeat for bob.
            c = self.conn()
            c.execute("UPDATE rule_modes SET since=? WHERE "
                      "rule_id='impossible_travel'",
                      ((NOW - timedelta(days=30)).isoformat(),))
            c.commit()
            detection.promote_rule(c, 'impossible_travel', 'admin')
            c.commit()
            c.close()
            self.add_prior_login(
                'bob', NOW - timedelta(minutes=30), 'EG', 8452,
                lat=30.04, lon=31.24)
            self.ingest(username='bob', source_ip='45.33.32.11')
            found = self.incidents('Impossible travel')
            self.assertEqual(len(found), 1)
            reasons = json.loads(found[0]['reasons'])
            self.assertTrue(any(
                'successful logins' in r for r in reasons))
            self.assertFalse(any(
                r.startswith(('EN:', 'AR:')) for r in reasons))
            self.assertEqual(found[0]['mitre'], 'T1078')
        finally:
            enrich.set_runtime_config(
                {k: self.app.config.get(k)
                 for k in enrich.CONFIG_KEYS})

    def test_country_change_variant_without_coordinates(self):
        self.add_prior_login('alice', NOW - timedelta(minutes=45),
                             'EG', 8452)
        self.ingest(username='alice', source_ip='9.9.9.10')
        self.assertEqual(len(self.rule_hits('impossible_travel')), 1)
        # Same country again quickly: no impossible travel.
        self.add_prior_login('carol', NOW - timedelta(minutes=45),
                             'EG', 8452)
        self.ingest(username='carol', source_ip='41.32.0.11')
        self.assertEqual(len(self.rule_hits('impossible_travel')), 1)

    def test_new_country_and_asn_need_baseline(self):
        for days_ago in (25, 23, 21, 19, 17, 15, 13, 11, 9, 7, 5, 3):
            self.add_prior_login(
                'alice', NOW - timedelta(days=days_ago), 'EG', 8452)
        self.ingest(username='alice', source_ip='9.9.9.10')
        self.assertEqual(len(self.rule_hits('new_country_for_user')), 1)
        self.assertEqual(len(self.rule_hits('new_asn_for_user')), 1)
        # Thin history: no new-country/asn hits for dave.
        self.add_prior_login('dave', NOW - timedelta(days=30),
                             'EG', 8452)
        self.ingest(username='dave', source_ip='9.9.9.11')
        self.assertEqual(len(self.rule_hits('new_country_for_user')), 1)
        self.assertEqual(len(self.rule_hits('new_asn_for_user')), 1)

    def test_hosting_and_many_countries(self):
        self.add_prior_login('alice', NOW - timedelta(minutes=40),
                             'EG', 8452)
        self.add_prior_login('alice', NOW - timedelta(minutes=20),
                             'DE', 3320, ip='9.9.9.10')
        self.ingest(username='alice', source_ip='45.33.32.10')
        self.assertEqual(
            len(self.rule_hits('login_from_hosting_asn')), 1)
        self.assertEqual(
            len(self.rule_hits('many_countries_one_user')), 1)
        self.assertEqual(self.incidents(), [])  # all monitor mode

    def test_allowlist_suppresses_and_expiry_stops_it(self):
        c = self.conn()
        enrich.add_allowlist(
            c, kind='user', value='alice', rule_id='', target_id=None,
            reason='known travel',
            expires_at=(NOW + timedelta(days=2)).isoformat(),
            actor='admin')
        c.commit()
        c.close()
        self.add_prior_login('alice', NOW - timedelta(minutes=30),
                             'EG', 8452)
        self.ingest(username='alice', source_ip='45.33.32.10')
        self.assertEqual(self.rule_hits(), [])
        # Expired entry suppresses nothing.
        c = self.conn()
        c.execute('UPDATE geo_allowlist SET expires_at=?',
                  ((NOW - timedelta(hours=1)).isoformat(),))
        c.commit()
        c.close()
        self.ingest(username='alice', source_ip='45.33.32.11')
        self.assertTrue(self.rule_hits('login_from_hosting_asn'))

    def test_allowlist_ui_admin_only_csrf_audited(self):
        analyst = self.client_for('analyst_a')
        self.assertEqual(analyst.get('/enrichment').status_code, 403)
        admin = self.client_for('admin')
        page = admin.get('/enrichment')
        self.assertEqual(page.status_code, 200)
        self.assertIn('Geo rule allowlist',
                      page.get_data(as_text=True))
        resp = admin.post('/enrichment/allowlist', data={
            'kind': 'ip', 'value': '45.33.32.10', 'rule_id': '',
            'target_id': '', 'reason': 'known VPN exit',
            'expires_at': '2099-01-01',
            'csrf_token': self.csrf(admin)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertEqual(len(enrich.list_allowlist(c)), 1)
        audit = c.execute(
            "SELECT * FROM audit_log WHERE "
            "action='geo_allowlist_add'").fetchone()
        self.assertIsNotNone(audit)
        entry_id = enrich.list_allowlist(c)[0]['id']
        c.close()
        # Missing CSRF is refused.
        resp = admin.post(
            f'/enrichment/allowlist/{entry_id}/delete', data={})
        self.assertEqual(resp.status_code, 400)
        resp = admin.post(
            f'/enrichment/allowlist/{entry_id}/delete',
            data={'csrf_token': self.csrf(admin)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertEqual(enrich.list_allowlist(c), [])
        c.close()

    # reputation -----------------------------------------------------
    def _list_cfg(self):
        return enrich.resolve_config({
            'DATA_DIR': self.data_dir,
            'SIEM_REPUTATION_LIST_URLS':
                'blocklist=https://lists.example.com/block.txt,'
                'tor=https://lists.example.com/tor.txt'})

    def test_local_lists_refresh_and_hit(self):
        bodies = {
            'block.txt': b'# comment\n8.8.8.0/24\n10.0.0.0/8\njunk\n',
            'tor.txt': b'1.1.1.1\n',
        }
        calls = []

        def transport(url, headers, timeout):
            calls.append(url)
            for name, body in bodies.items():
                if url.endswith(name):
                    return 200, body
            return 404, b''

        cfg = self._list_cfg()
        c = self.conn()
        result = enrich.refresh_reputation_lists(
            c, cfg, transport=transport, now=NOW)
        c.commit()
        self.assertEqual(result['blocklist'], 'updated:1')
        self.assertEqual(result['tor'], 'updated:1')
        # Daily cadence: a second refresh is skipped as fresh.
        again = enrich.refresh_reputation_lists(
            c, cfg, transport=transport, now=NOW)
        self.assertEqual(again, {'blocklist': 'fresh', 'tor': 'fresh'})
        self.assertEqual(len(calls), 2)
        rows = enrich.reputation_for_ip(c, '8.8.8.8', cfg, now=NOW)
        c.commit()
        self.assertEqual(rows[0]['source'], 'local-list:blocklist')
        self.assertEqual(rows[0]['score'], 100)
        self.assertEqual(rows[0]['categories'], ['blocklist'])
        rows = enrich.reputation_for_ip(c, '1.1.1.1', cfg, now=NOW)
        self.assertEqual(rows[0]['categories'], ['tor-exit'])
        c.close()

    def test_list_fetch_ssrf_and_failure_keeps_entries(self):
        cfg = enrich.resolve_config({
            'DATA_DIR': self.data_dir,
            'SIEM_REPUTATION_LIST_URLS':
                'blocklist=https://127.0.0.1/block.txt'})
        c = self.conn()
        result = enrich.refresh_reputation_lists(
            c, cfg, transport=lambda u, h, t: (200, b'8.8.8.8\n'),
            now=NOW, force=True)
        self.assertTrue(result['blocklist'].startswith('failed:'))
        # Redirect to a private address is refused on the next hop.
        def redirecting(url, headers, timeout):
            return 302, ({'location': 'https://10.0.0.5/x'}, b'')

        cfg2 = self._list_cfg()
        result = enrich.refresh_reputation_lists(
            c, cfg2, transport=redirecting, now=NOW, force=True)
        self.assertTrue(result['blocklist'].startswith('failed:'))
        c.close()

    def _external_cfg(self, **extra):
        return enrich.resolve_config({
            'DATA_DIR': self.data_dir,
            'SIEM_REPUTATION_EXTERNAL': '1',
            'SIEM_ABUSEIPDB_KEY': 'synthetic-key', **extra})

    def test_external_opt_in_cache_ttl_and_ip_only(self):
        seen = []

        def transport(url, headers, timeout):
            seen.append((url, headers, timeout))
            return 200, json.dumps({'data': {
                'abuseConfidenceScore': 85, 'isTor': True,
                'usageType': 'Data Center/Web Hosting/Transit'}}).encode()

        cfg = self._external_cfg()
        c = self.conn()
        rows = enrich.reputation_for_ip(
            c, '8.8.8.8', cfg, transport=transport, now=NOW)
        c.commit()
        self.assertEqual(rows[0]['source'], 'external')
        self.assertEqual(rows[0]['score'], 85)
        self.assertIn('reported-abuse', rows[0]['categories'])
        self.assertIn('tor-exit', rows[0]['categories'])
        expires = enrich._parse_iso(rows[0]['expires_at'])
        self.assertAlmostEqual((expires - NOW).days, 3, delta=1)
        url, headers, timeout = seen[0]
        self.assertIn('ipAddress=8.8.8.8', url)
        self.assertNotIn('alice', url)
        self.assertEqual(headers['Key'], 'synthetic-key')
        self.assertLessEqual(timeout, 3)
        # Cached: no second external call.
        enrich.reputation_for_ip(c, '8.8.8.8', cfg,
                                 transport=transport, now=NOW)
        self.assertEqual(len(seen), 1)
        c.close()

    def test_external_negative_ttl_and_budget_cap(self):
        calls = []

        def transport(url, headers, timeout):
            calls.append(url)
            return 200, json.dumps(
                {'data': {'abuseConfidenceScore': 0}}).encode()

        cfg = self._external_cfg(SIEM_REPUTATION_DAILY_BUDGET='1')
        c = self.conn()
        rows = enrich.reputation_for_ip(
            c, '8.8.8.8', cfg, transport=transport, now=NOW)
        c.commit()
        expires = enrich._parse_iso(rows[0]['expires_at'])
        self.assertAlmostEqual(
            (expires - NOW).total_seconds(), 12 * 3600, delta=120)
        # Budget spent: a different IP gets no external lookup.
        rows = enrich.reputation_for_ip(
            c, '1.1.1.1', cfg, transport=transport, now=NOW)
        c.commit()
        self.assertEqual(rows, [])
        self.assertEqual(len(calls), 1)
        c.close()

    def test_external_off_by_default_and_failure_fail_open(self):
        def exploding(url, headers, timeout):
            raise TimeoutError('synthetic timeout')

        c = self.conn()
        # Default config: external off, transport never touched.
        self.assertEqual(enrich.reputation_for_ip(
            c, '8.8.8.8', self.cfg, transport=exploding, now=NOW), [])
        # Enabled but timing out: still returns, never raises.
        self.assertEqual(enrich.reputation_for_ip(
            c, '8.8.8.8', self._external_cfg(),
            transport=exploding, now=NOW), [])
        c.close()

    def test_incident_creation_reputation_failure_keeps_202(self):
        # Brute-force burst creates an incident; the external lookup
        # explodes; ingest must still answer 202.
        app = create_app({
            'DB_PATH': self.db, 'DATA_DIR': self.data_dir,
            'SECRET_KEY': 't', 'TESTING': True,
            'SIEM_REPUTATION_EXTERNAL': '1',
            'SIEM_ABUSEIPDB_KEY': 'synthetic-key'})
        self.app = app
        with mock.patch.object(
                enrich, '_https_get',
                side_effect=TimeoutError('synthetic')):
            for _ in range(5):
                resp = self.ingest(event_type='login_failed',
                                   username='victim',
                                   source_ip='8.8.8.8')
        self.assertEqual(resp.status_code, 202)
        self.assertTrue(self.incidents('Brute-force'))

    def test_incident_detail_geo_reputation_and_scope(self):
        self.ingest(username='alice', source_ip='45.33.32.10')
        c = self.conn()
        # A local-list verdict + a manual incident on that event.
        enrich._store_reputation(c, '45.33.32.10',
                                 'local-list:blocklist', 100,
                                 ['blocklist'], self.cfg, NOW)
        event = c.execute('SELECT * FROM events').fetchone()
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,'
            'severity,risk_score,reasons,mitre,username,source_ip,'
            'first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            ('manual-1', self.targets['AlphaSite'], 'Manual check',
             'high', 70, '["reason"]', 'T1078', 'alice',
             '45.33.32.10', dbmod.now_iso(), dbmod.now_iso()))
        incident_id = cur.lastrowid
        c.execute('INSERT INTO incident_events VALUES(?,?)',
                  (incident_id, event['id']))
        c.commit()
        c.close()
        analyst = self.client_for('analyst_a')
        page = analyst.get(
            f'/incidents/{incident_id}').get_data(as_text=True)
        self.assertIn('Location, network and reputation', page)
        self.assertIn('AS63949', page)
        self.assertIn('local-list:blocklist', page)
        # Out-of-scope analyst: detail and refresh both 404.
        other = self.client_for('analyst_b')
        self.assertEqual(
            other.get(f'/incidents/{incident_id}').status_code, 404)
        resp = other.post(
            f'/incidents/{incident_id}/reputation',
            data={'csrf_token': self.csrf(other)})
        self.assertEqual(resp.status_code, 404)
        # Viewer is read-only.
        viewer = self.client_for('viewer_a')
        resp = viewer.post(
            f'/incidents/{incident_id}/reputation',
            data={'csrf_token': self.csrf(viewer)})
        self.assertEqual(resp.status_code, 403)
        # In-scope refresh works and is audited.
        resp = analyst.post(
            f'/incidents/{incident_id}/reputation',
            data={'csrf_token': self.csrf(analyst)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertIsNotNone(c.execute(
            "SELECT 1 FROM audit_log WHERE "
            "action='reputation_refresh'").fetchone())
        c.close()

    # migration + CLI --------------------------------------------------
    def test_migration_from_pre_phase4(self):
        self.ingest(username='alice', source_ip='41.32.0.10')
        c = self.conn()
        for table in ('ip_enrichment', 'ip_reputation',
                      'reputation_list_entries', 'reputation_sources',
                      'reputation_budget', 'geo_allowlist'):
            c.execute(f'DROP TABLE {table}')
        for column in ('geo_country', 'geo_asn', 'geo_asn_org',
                       'geo_is_hosting', 'geo_lat', 'geo_lon'):
            c.execute(f'ALTER TABLE events DROP COLUMN {column}')
        c.commit()
        c.close()
        dbmod.init_db(self.db)
        backups = os.listdir(os.path.join(self.data_dir, 'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups), backups)
        c = self.conn()
        tables = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({'ip_enrichment', 'geo_allowlist'} <= tables)
        columns = {r['name'] for r in c.execute(
            'PRAGMA table_info(events)')}
        self.assertIn('geo_country', columns)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM events').fetchone()['n'], 1)
        c.close()
        # Admin login + existing API key ingest still work.
        self.client_for('admin')
        resp = self.ingest(username='alice', source_ip='41.32.0.11')
        self.assertEqual(resp.status_code, 202)

    def test_cli_geoip_update_requires_credentials(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('SIEM_MAXMIND_ACCOUNT_ID', None)
            os.environ.pop('SIEM_MAXMIND_LICENSE_KEY', None)
            self.assertEqual(
                cli_main(['geoip-update', '--db', self.db]), 2)

    def test_cli_reputation_update_unconfigured(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('SIEM_REPUTATION_LIST_URLS', None)
            self.assertEqual(
                cli_main(['reputation-update', '--db', self.db]), 0)


if __name__ == '__main__':
    unittest.main()
