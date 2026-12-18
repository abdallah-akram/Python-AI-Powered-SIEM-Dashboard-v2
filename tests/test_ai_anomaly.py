"""AI anomaly (Isolation Forest) tests. Synthetic events only."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import ai_anomaly, db as dbmod, detection  # noqa: E402
from tests.test_dashboard import DashboardTest  # noqa: E402


def benign_events(n=240):
    events = []
    users = ['sara', 'omar', 'mona', 'karim']
    for i in range(n):
        events.append({
            'id': i + 1, 'event_id': f'b{i}', 'target_id': 1,
            'username': users[i % 4],
            'source_ip': f'10.0.0.{11 + (i % 4)}',
            'event_type': 'page_view' if i % 5 else 'login_success',
            'outcome': 'success', 'service': 'frontend',
            'http_status': 200, 'bytes_out': 2000 + (i % 7) * 300,
            'duration_ms': 80 + (i % 5) * 20,
            'ts': f'2026-12-16T{9 + (i % 8):02d}:{(i * 7) % 60:02d}:00+00:00',
            'received_at': '2026-12-16T12:00:00+00:00',
            'synthetic': 1,
        })
    return events


ANOMALY = {
    'id': 9999, 'event_id': 'ai-rare', 'target_id': 1,
    'username': 'never_seen_user', 'source_ip': '203.0.113.77',
    'event_type': 'data_export', 'outcome': 'success',
    'service': 'frontend', 'http_status': 200,
    'bytes_out': 90_000_000, 'duration_ms': 45000,
    'rows_returned': 50000,
    'ts': '2026-12-16T03:12:00+00:00',
    'received_at': '2026-12-16T03:12:01+00:00', 'synthetic': 1,
}


class AiAnomalyUnitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'models', 'ai.json')

    def tearDown(self):
        self.tmp.cleanup()

    def test_train_evaluate_flags_anomaly_not_benign(self):
        artifact = ai_anomaly.train(benign_events())
        ai_anomaly.save_model(artifact, self.path)
        status = ai_anomaly.model_status(self.path)
        self.assertTrue(status['version'].startswith(
            ai_anomaly.MODEL_VERSION + '+'))
        self.assertEqual(status['format_version'],
                         ai_anomaly.MODEL_VERSION)
        self.assertEqual(status['contamination'], 0.02)
        self.assertTrue(status['sha256'])
        self.assertEqual(status['training_events'], 240)
        model = ai_anomaly.load_model(self.path)
        flagged = ai_anomaly.evaluate(
            model, benign_events(40) + [ANOMALY])
        ids = [f['event_id'] for f in flagged]
        self.assertIn('ai-rare', ids)
        # benign false positives stay a small minority
        self.assertLessEqual(len(flagged), 6)
        hit = [f for f in flagged if f['event_id'] == 'ai-rare'][0]
        self.assertEqual(hit['method'], 'ai_anomaly')
        self.assertGreater(hit['score'], hit['threshold'])
        self.assertTrue(hit['reasons'])
        self.assertNotIn('reasons_ar', hit)

    def test_no_label_leakage_features(self):
        for banned in ('synthetic', 'label', 'severity', 'risk_score',
                       'evidence', 'method'):
            self.assertNotIn(banned, ai_anomaly.FEATURES)
        # flipping the synthetic label must not change the score
        artifact = ai_anomaly.train(benign_events())
        ai_anomaly.save_model(artifact, self.path)
        model = ai_anomaly.load_model(self.path)
        a = dict(ANOMALY, synthetic=1)
        b = dict(ANOMALY, synthetic=0)
        fa = ai_anomaly.evaluate(model, [a])
        fb = ai_anomaly.evaluate(model, [b])
        self.assertEqual(fa[0]['score'], fb[0]['score'])

    def test_tampered_artifact_refused(self):
        ai_anomaly.save_model(ai_anomaly.train(benign_events()), self.path)
        with open(self.path, encoding='utf-8') as fh:
            data = json.load(fh)
        data['threshold'] = -999  # attacker flags everything / nothing
        with open(self.path, 'w', encoding='utf-8') as fh:
            json.dump(data, fh)
        with self.assertRaises(ai_anomaly.ModelIntegrityError):
            ai_anomaly.load_model(self.path)
        with self.assertRaises(ai_anomaly.ModelIntegrityError):
            ai_anomaly.model_status(self.path)

    def test_too_few_events_refused_and_missing_status(self):
        with self.assertRaises(ValueError):
            ai_anomaly.train(benign_events(10))
        self.assertIsNone(ai_anomaly.model_status(self.path))

    def test_incident_dedup_and_cap(self):
        tmp_db = os.path.join(self.tmp.name, 't.db')
        dbmod.init_db(tmp_db)
        conn = dbmod.connect(tmp_db)
        conn.execute(
            "INSERT INTO targets(id,name,key_id,key_salt,key_hash,"
            "created_at) VALUES(1,'t','k','s','h','2026-01-01')")
        for i in range(30):
            conn.execute(
                "INSERT INTO events(id,event_id,target_id,ts,received_at,"
                "event_type,synthetic) VALUES(?,?,?,?,?,?,1)",
                (100 + i, f'e{i}', 1, '2026-12-16T03:00:00+00:00',
                 '2026-12-16T03:00:00+00:00', 'data_export'))
        # ai_anomaly defaults to Monitor (v4 Phase 4); this
        # dedup test simulates a promoted rule.
        conn.execute(
            "INSERT INTO rule_modes(rule_id,mode,since) "
            "VALUES('ai_anomaly','enforce','2026-01-01')")
        conn.commit()
        flagged = [{
            'event_pk': 100 + i, 'target_id': 1, 'username': 'ghost',
            'source_ip': '203.0.113.1', 'event_type': 'data_export',
            'service': 'frontend', 'ts': '2026-12-16T03:00:00+00:00',
            'received_at': '2026-12-16T03:00:00+00:00',
            'score': 0.9, 'threshold': 0.5, 'risk_score': 80,
            'reasons': ['rare'], 'synthetic': True,
        } for i in range(30)]
        touched = detection.create_ai_incidents(conn, flagged)
        conn.commit()
        self.assertEqual(len(touched), 1)  # same story, one incident
        row = conn.execute(
            "SELECT method,title FROM incidents").fetchone()
        self.assertEqual(row['method'], 'ai_anomaly')
        links = conn.execute(
            'SELECT COUNT(*) n FROM incident_events').fetchone()['n']
        self.assertEqual(links, 30)
        conn.close()


class AiAnomalyAppTest(DashboardTest):
    def setUp(self, lab_mode=True):
        super().setUp(lab_mode=lab_mode)
        self.app.config['AI_MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'ai.json')
        self.app.config['MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'baseline.json')

    def test_lab_mode_off_blocks_lab(self):
        # This subclass runs with LAB_MODE on; the off case is covered
        # by DashboardTest itself.
        self.login()
        self.assertEqual(self.client.get('/lab').status_code, 200)

    def test_lab_train_evaluate_ai_and_panel(self):
        self.login()
        # honest untrained state on the dashboard
        page = self.client.get('/')
        self.assertIn(b'AI anomaly detection', page.data)
        self.assertIn(b'AI model not trained', page.data)
        api_key = self.make_target()
        csrf = self.csrf(self.client)
        # evaluate before training -> honest 409
        resp = self.client.post('/api/lab/evaluate_ai',
                                data={'csrf_token': csrf})
        self.assertEqual(resp.status_code, 409)
        # seed a benign baseline through signed ingest
        users = ['sara', 'omar', 'mona', 'karim']
        for i in range(120):
            self.ingest(api_key, {
                'event_id': f'ai-b{i}',
                'event_type': 'page_view' if i % 5 else 'login_success',
                'username': users[i % 4], 'synthetic': True,
                'bytes_out': 1500 + (i % 9) * 400,
                'duration_ms': 60 + (i % 7) * 30,
                'timestamp': f'2026-12-16T{9 + i % 8:02d}:'
                             f'{(i * 11) % 60:02d}:00+00:00'})
        # poison confirmation mandatory
        resp = self.client.post('/api/lab/retrain_ai',
                                data={'csrf_token': csrf})
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post(
            '/api/lab/retrain_ai',
            data={'csrf_token': csrf, 'confirm_poison_warning': 'yes'})
        self.assertEqual(resp.status_code, 200, resp.data)
        # anomalous event, then evaluate
        self.ingest(api_key, {
            'event_id': 'ai-rare', 'event_type': 'data_export',
            'username': 'never_seen_user', 'synthetic': True,
            'bytes_out': 90_000_000, 'duration_ms': 45000,
            'timestamp': '2026-12-16T03:12:00+00:00'})
        resp = self.client.post('/api/lab/evaluate_ai',
                                data={'csrf_token': csrf})
        data = resp.get_json()
        self.assertEqual(data['method'], 'ai_anomaly')
        self.assertGreaterEqual(data['flagged_total'], 1)
        # Monitor by default: lab evaluation records shadow
        # hits, not incidents, until the rule is promoted.
        self.assertEqual(data['incidents_created_or_updated'], 0)
        self.assertEqual(data['rule_state'], 'Monitor')
        conn = sqlite3.connect(self.db)
        row = conn.execute(
            "SELECT id,method FROM incidents WHERE method='ai_anomaly'"
        ).fetchone()
        hits = conn.execute(
            "SELECT COUNT(*) FROM rule_hits "
            "WHERE rule_id='ai_anomaly'").fetchone()[0]
        conn.close()
        self.assertIsNone(row)
        self.assertGreaterEqual(hits, 1)
        # Lab isolation: production artifact never written, so
        # the overview honestly shows no production AI model.
        self.assertFalse(os.path.exists(
            self.app.config['AI_MODEL_PATH']))
        page = self.client.get('/')
        self.assertIn(b'AI model not trained', page.data)
        lab = self.client.get('/lab')
        self.assertIn(b'Isolation Forest', lab.data)
        self.assertIn(b'Last AI evaluation', lab.data)


if __name__ == '__main__':
    unittest.main()
