"""Per-user target scoping (v3 Phase 2): the one place that decides
which targets a signed-in user may see.

Model: Admins implicitly see every target. Analyst/Viewer users see
only targets an Admin explicitly assigned in ``user_targets``; no
assignment means they see nothing (an explicit empty state, never an
error and never a fallback to "all"). Every query that reads events,
incidents, rule hits, targets or aggregates derived from them must go
through :func:`visible_target_ids` + :func:`clause` (or a helper that
requires the scope), so a new page cannot silently leak another
target's data by forgetting a filter.

Scope representation: ``None`` means unrestricted (Admin); a
``frozenset`` of target ids (possibly empty) means exactly those.
Rows with a NULL ``target_id`` (legacy incidents / shadow hits) match
only the unrestricted scope.
"""
from typing import Optional, Tuple

# A scope is None (Admin, all targets) or a frozenset of target ids.
Scope = Optional[frozenset]

ADMIN_ROLE = 'Admin'


def is_admin(user) -> bool:
    return user is not None and user['role'] == ADMIN_ROLE


def visible_target_ids(conn, user) -> Scope:
    """Target ids ``user`` may see: None for Admin (all), else the
    explicitly assigned set (empty when nothing is assigned)."""
    if is_admin(user):
        return None
    if user is None:
        return frozenset()
    try:
        # Phase 10: the internal self-test target is never in a
        # non-Admin user's scope, even if assigned before it was
        # marked internal.
        rows = conn.execute(
            'SELECT ut.target_id FROM user_targets ut '
            'JOIN targets t ON t.id=ut.target_id '
            'WHERE ut.user_id=? AND COALESCE(t.is_selftest,0)=0',
            (user['id'],)).fetchall()
    except Exception:
        # Table not migrated yet: fail closed (see nothing) rather
        # than open. init_db creates it at startup, so this only
        # guards direct calls against a pre-Phase-2 database.
        return frozenset()
    return frozenset(r['target_id'] for r in rows)


def clause(column: str, scope: Scope) -> Tuple[str, list]:
    """SQL fragment + params restricting ``column`` to ``scope``.

    ``column`` is a trusted literal from our own code (e.g.
    ``'e.target_id'``), never user input; ids are bound parameters.
    Empty scope yields ``1=0`` so totals, facets and pagination are
    honestly zero instead of leaking global counts."""
    if scope is None:
        return '1=1', []
    ids = sorted(scope)
    if not ids:
        return '1=0', []
    marks = ','.join('?' for _ in ids)
    return f'{column} IN ({marks})', ids


def can_see(scope: Scope, target_id) -> bool:
    """True when a row belonging to ``target_id`` is in scope.
    NULL-target rows are Admin-only."""
    if scope is None:
        return True
    return target_id is not None and target_id in scope


def assigned_target_ids(conn, user_id: int) -> frozenset:
    """Assignments for one user regardless of role (Admin UI)."""
    return frozenset(
        r['target_id'] for r in conn.execute(
            'SELECT target_id FROM user_targets WHERE user_id=?',
            (user_id,)).fetchall())


def grant(conn, user_id: int, target_id: int, granted_by: str,
          granted_at: str) -> bool:
    """Assign a target; returns False when already assigned."""
    cur = conn.execute(
        'INSERT OR IGNORE INTO user_targets'
        '(user_id,target_id,granted_by,granted_at) VALUES(?,?,?,?)',
        (user_id, target_id, granted_by, granted_at))
    return cur.rowcount > 0


def revoke(conn, user_id: int, target_id: int) -> bool:
    """Unassign a target; returns False when it was not assigned."""
    cur = conn.execute(
        'DELETE FROM user_targets WHERE user_id=? AND target_id=?',
        (user_id, target_id))
    return cur.rowcount > 0


# ---------------------------------------------------------------------
# Route policy registry. EVERY Flask endpoint (except static files)
# must be declared here with the roles allowed and its scope policy;
# tests/test_phase2.py enumerates app.url_map and fails when a route
# is missing, so a future route cannot ship without a conscious
# role + scope decision.
#
# roles: tuple of roles allowed, 'public' (no login), or 'api-key'
#        (ingest, authenticated by target API key + HMAC).
# scope: 'scoped'   data reads filtered by visible_target_ids
#        'admin'    Admin-only, sees all targets implicitly
#        'self'     only the signed-in user's own account/session
#        'public'   no target data at all
#        'api-key'  scoped by the authenticated key's target
# csrf:  True when a state-changing route requires the CSRF token.
ROUTE_POLICIES = {
    'health': {'roles': 'public', 'scope': 'public', 'csrf': False},
    'setup': {'roles': 'public', 'scope': 'public', 'csrf': True},
    'login': {'roles': 'public', 'scope': 'public', 'csrf': True},
    'logout': {'roles': ('Admin', 'Analyst', 'Viewer'),
               'scope': 'self', 'csrf': True},
    'account': {'roles': ('Admin', 'Analyst', 'Viewer'),
                'scope': 'self', 'csrf': True},
    'change_password': {'roles': ('Admin', 'Analyst', 'Viewer'),
                        'scope': 'self', 'csrf': False},
    'users': {'roles': ('Admin',), 'scope': 'admin', 'csrf': True},
    'ingest': {'roles': 'api-key', 'scope': 'api-key', 'csrf': False},
    'index': {'roles': ('Admin', 'Analyst', 'Viewer'),
              'scope': 'scoped', 'csrf': False},
    'api_stats': {'roles': ('Admin', 'Analyst', 'Viewer'),
                  'scope': 'scoped', 'csrf': False},
    'incidents': {'roles': ('Admin', 'Analyst', 'Viewer'),
                  'scope': 'scoped', 'csrf': False},
    'events': {'roles': ('Admin', 'Analyst', 'Viewer'),
               'scope': 'scoped', 'csrf': False},
    'incident_detail': {'roles': ('Admin', 'Analyst', 'Viewer'),
                        'scope': 'scoped', 'csrf': False},
    'triage': {'roles': ('Admin', 'Analyst'),
               'scope': 'scoped', 'csrf': True},
    'export_csv': {'roles': ('Admin', 'Analyst'),
                   'scope': 'scoped', 'csrf': False},
    'export_pdf': {'roles': ('Admin', 'Analyst'),
                   'scope': 'scoped', 'csrf': False},
    # GET /targets: Admin sees all with key management; Analyst/Viewer
    # see only assigned targets and never any key material. Creating,
    # rotating and revoking keys stay Admin-only (separate routes).
    'targets': {'roles': ('Admin', 'Analyst', 'Viewer'),
                'scope': 'scoped', 'csrf': False},
    'create_target': {'roles': ('Admin',), 'scope': 'admin',
                      'csrf': True},
    'rotate_target': {'roles': ('Admin',), 'scope': 'admin',
                      'csrf': True},
    'revoke_target': {'roles': ('Admin',), 'scope': 'admin',
                      'csrf': True},
    'audit_log': {'roles': ('Admin',), 'scope': 'admin',
                  'csrf': False},
    'health_detail': {'roles': ('Admin', 'Analyst', 'Viewer'),
                      'scope': 'scoped', 'csrf': False},
    'stream': {'roles': ('Admin', 'Analyst', 'Viewer'),
               'scope': 'scoped', 'csrf': False},
    'training_page': {'roles': ('Admin',), 'scope': 'admin',
                      'csrf': False},
    'training_ai': {'roles': ('Admin',), 'scope': 'admin',
                    'csrf': True},
    'training_statistical': {'roles': ('Admin',), 'scope': 'admin',
                             'csrf': True},
    # v4 Phase 4: lab->production model promotion is Admin-only,
    # CSRF + step-up in the handler, validated + audited.
    'training_promote_lab_ai': {'roles': ('Admin',),
                                'scope': 'admin', 'csrf': True},
    'training_promote_lab_statistical': {
        'roles': ('Admin',), 'scope': 'admin', 'csrf': True},
    # v4 Phase 4 analytics: Admin global, Analyst scoped to
    # assigned targets (unattributed counters Admin-only).
    'analytics_page': {'roles': ('Admin', 'Analyst'),
                       'scope': 'scoped', 'csrf': False},
    'rules_page': {'roles': ('Admin',), 'scope': 'admin',
                   'csrf': False},
    'rule_promote': {'roles': ('Admin',), 'scope': 'admin',
                     'csrf': True},
    'rule_demote': {'roles': ('Admin',), 'scope': 'admin',
                    'csrf': True},
    'rule_state': {'roles': ('Admin',), 'scope': 'admin',
                   'csrf': True},
    # Phase 3 notifications: the page is scoped (global channels and
    # their delivery log are Admin-only; target channels need the
    # target assigned). Managing a channel additionally requires
    # being its creator or an Admin; Viewers are read-only.
    'notifications_page': {'roles': ('Admin', 'Analyst', 'Viewer'),
                           'scope': 'scoped', 'csrf': False},
    'notification_channel_create': {
        'roles': ('Admin', 'Analyst'), 'scope': 'scoped',
        'csrf': True},
    'notification_channel_test': {
        'roles': ('Admin', 'Analyst'), 'scope': 'scoped',
        'csrf': True},
    'notification_channel_toggle': {
        'roles': ('Admin', 'Analyst'), 'scope': 'scoped',
        'csrf': True},
    'notification_channel_delete': {
        'roles': ('Admin', 'Analyst'), 'scope': 'scoped',
        'csrf': True},
    # Phase 4 enrichment: status + allowlist are Admin-only (an
    # allowlist entry may be global or scoped to one target). The
    # on-demand reputation refresh is scoped to the incident's
    # target (404 out of scope); Viewers are read-only.
    'enrichment_page': {'roles': ('Admin',), 'scope': 'admin',
                        'csrf': False},
    'enrichment_allowlist_create': {'roles': ('Admin',),
                                    'scope': 'admin',
                                    'csrf': True},
    'enrichment_allowlist_delete': {'roles': ('Admin',),
                                    'scope': 'admin',
                                    'csrf': True},
    'incident_reputation_refresh': {
        'roles': ('Admin', 'Analyst'), 'scope': 'scoped',
        'csrf': True},
    # Phase 6 entity pages: scoped reads for every role; an entity
    # with no data in scope renders the same empty state as a
    # nonexistent one (no existence oracle). Saved searches: own +
    # shared-within-scope reads/runs for every role; create/edit/
    # delete are Admin/Analyst and owner-only (Viewers read-only).
    'entity_user': {'roles': ('Admin', 'Analyst', 'Viewer'),
                    'scope': 'scoped', 'csrf': False},
    'entity_ip': {'roles': ('Admin', 'Analyst', 'Viewer'),
                  'scope': 'scoped', 'csrf': False},
    'entity_service': {'roles': ('Admin', 'Analyst', 'Viewer'),
                       'scope': 'scoped', 'csrf': False},
    'saved_search_create': {'roles': ('Admin', 'Analyst'),
                            'scope': 'scoped', 'csrf': True},
    'saved_search_edit': {'roles': ('Admin', 'Analyst'),
                          'scope': 'scoped', 'csrf': True},
    'saved_search_delete': {'roles': ('Admin', 'Analyst'),
                            'scope': 'scoped', 'csrf': True},
    'saved_search_run': {'roles': ('Admin', 'Analyst', 'Viewer'),
                         'scope': 'scoped', 'csrf': False},
    # Phase 7 cases/assets: notes/assignment/priority/links are
    # scoped Admin/Analyst writes (Viewer read-only on the detail
    # page); case exports are scoped Admin/Analyst reads; assets
    # are a scoped read for every role with Admin-only
    # confirm/edit and maintenance windows.
    'incident_note_create': {
        'roles': ('Admin', 'Analyst'), 'scope': 'scoped',
        'csrf': True},
    'incident_assign': {'roles': ('Admin', 'Analyst'),
                        'scope': 'scoped', 'csrf': True},
    'incident_priority': {'roles': ('Admin', 'Analyst'),
                          'scope': 'scoped', 'csrf': True},
    'incident_link_create': {'roles': ('Admin', 'Analyst'),
                             'scope': 'scoped', 'csrf': True},
    'incident_link_delete': {'roles': ('Admin', 'Analyst'),
                             'scope': 'scoped', 'csrf': True},
    'incident_export_json': {'roles': ('Admin', 'Analyst'),
                             'scope': 'scoped', 'csrf': False},
    'incident_export_pdf': {'roles': ('Admin', 'Analyst'),
                            'scope': 'scoped', 'csrf': False},
    'assets_page': {'roles': ('Admin', 'Analyst', 'Viewer'),
                    'scope': 'scoped', 'csrf': False},
    'asset_update': {'roles': ('Admin',), 'scope': 'admin',
                     'csrf': True},
    'maintenance_create': {'roles': ('Admin',), 'scope': 'admin',
                           'csrf': True},
    'maintenance_delete': {'roles': ('Admin',), 'scope': 'admin',
                           'csrf': True},
    # Phase 8 MFA: account security is self-only; the pending
    # challenge/enrolment pages are reachable only with a
    # password-proven pending session (roles 'public' here means
    # no full login — the handlers enforce the pending state and
    # grant no authenticated access). Step-up needs a full login.
    'mfa_page': {'roles': ('Admin', 'Analyst', 'Viewer'),
                 'scope': 'self', 'csrf': False},
    'mfa_enroll_page': {'roles': 'public', 'scope': 'self',
                        'csrf': False},
    'mfa_enroll_start': {'roles': ('Admin', 'Analyst', 'Viewer'),
                         'scope': 'self', 'csrf': True},
    'mfa_enroll_confirm': {'roles': ('Admin', 'Analyst', 'Viewer'),
                           'scope': 'self', 'csrf': True},
    'mfa_challenge': {'roles': 'public', 'scope': 'self',
                      'csrf': True},
    'mfa_stepup': {'roles': ('Admin', 'Analyst', 'Viewer'),
                   'scope': 'self', 'csrf': True},
    'mfa_disable': {'roles': ('Admin', 'Analyst', 'Viewer'),
                    'scope': 'self', 'csrf': True},
    'mfa_recovery_regenerate': {
        'roles': ('Admin', 'Analyst', 'Viewer'),
        'scope': 'self', 'csrf': True},
    # Phase 9 operations: global ops data (paths, disk, leases,
    # backup state) is Admin-only; reads are audited.
    'status_page': {'roles': ('Admin',), 'scope': 'admin',
                    'csrf': False},
    'api_status': {'roles': ('Admin',), 'scope': 'admin',
                   'csrf': False},
    # Phase 10 differentiators. Honeytoken decoys and the pipeline
    # self-test are Admin-only (decoy paths are sensitive; the
    # self-test target is internal). The weekly digest is self-
    # scoped: each user sees/sends only their own targets' digest
    # to their own channels.
    'honeytokens_page': {'roles': ('Admin',), 'scope': 'admin',
                         'csrf': False},
    'honeytoken_create': {'roles': ('Admin',), 'scope': 'admin',
                          'csrf': True},
    'honeytoken_toggle': {'roles': ('Admin',), 'scope': 'admin',
                          'csrf': True},
    'honeytoken_delete': {'roles': ('Admin',), 'scope': 'admin',
                          'csrf': True},
    'selftest_page': {'roles': ('Admin',), 'scope': 'admin',
                      'csrf': False},
    'selftest_run': {'roles': ('Admin',), 'scope': 'admin',
                     'csrf': True},
    'notification_channel_selftest': {
        'roles': ('Admin',), 'scope': 'admin', 'csrf': True},
    'digest_page': {'roles': ('Admin', 'Analyst', 'Viewer'),
                    'scope': 'scoped', 'csrf': False},
    'digest_pdf': {'roles': ('Admin', 'Analyst', 'Viewer'),
                   'scope': 'scoped', 'csrf': False},
    'digest_send': {'roles': ('Admin', 'Analyst', 'Viewer'),
                    'scope': 'scoped', 'csrf': True},
    # v4 Phase 2 grouped-nav landing pages: scoped reads for
    # every role, same scope rules as the Overview aggregates.
    'entities_index': {'roles': ('Admin', 'Analyst', 'Viewer'),
                       'scope': 'scoped', 'csrf': False},
    'cases_page': {'roles': ('Admin', 'Analyst', 'Viewer'),
                   'scope': 'scoped', 'csrf': False},
    'threat_intelligence_page': {
        'roles': ('Admin', 'Analyst', 'Viewer'),
        'scope': 'scoped', 'csrf': False},
    'mitre_page': {'roles': ('Admin', 'Analyst', 'Viewer'),
                   'scope': 'scoped', 'csrf': False},
    'data_sources_page': {'roles': ('Admin', 'Analyst', 'Viewer'),
                          'scope': 'scoped', 'csrf': False},
    'lab': {'roles': ('Admin',), 'scope': 'admin', 'csrf': False},
    'lab_page_action': {'roles': ('Admin',), 'scope': 'admin',
                        'csrf': True},
    'lab_action': {'roles': ('Admin',), 'scope': 'admin',
                   'csrf': True},
}
