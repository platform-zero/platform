"""Grafana-specific interpretation. A native response never proves SSO."""


class Grafana:
    unit = 'p0v3-vm-grafana'
    database_unit = 'p0v3-vm-postgres.service'
    witnesses = ('not-run', 'issuer-navigation-failed', 'editor-verified')
    fields = {
        'unit': ('active','activating','failed','inactive','unknown'),
        'phase': ('unknown','database-connect','migrating','migrations-complete','http-start'),
        'driver': ('unknown','postgres','unexpected-sqlite'),
        'listener': ('unknown','not-listening','listening'),
        'postgres_tcp': ('unknown','failed','connected'),
        'http': ('no-address','no-status','http-200','http-1xx','http-2xx','http-3xx','http-4xx',
                 'http-5xx','mixed','refused','network-error','timed-out','unavailable'),
    }

    @staticmethod
    def diagnose(obs, witness):
        if obs['unit'] in ('inactive', 'failed'):
            return 'unit-not-active', ['unit'], 'Check unit transitions and exit evidence; cause unknown.'
        if obs['driver'] == 'unexpected-sqlite':
            return 'driver-mismatch', ['driver'], 'Check release database binding. Do not initialize a database.'
        if obs['postgres_tcp'] == 'failed':
            return ('dependency-path-failed', ['postgres_tcp','http'],
                    'Check the PostgreSQL listener and private path separately. Repeat TCP and native checks.')
        if (obs['unit'] == 'activating' and obs['phase'] == 'migrating' and
                obs['listener'] == 'not-listening' and obs['http'] == 'refused'):
            return ('starting-not-ready', ['unit','phase','listener','http'],
                    'Check migration completion within the startup deadline. No evidence of a stuck migration.')
        if obs['http'] in ('http-5xx','refused','timed-out','network-error'):
            return 'native-check-failed', ['http'], 'Check listener and database health independently; cause unknown.'
        if (obs['unit'], obs['listener'], obs['http'], obs['postgres_tcp']) != (
                'active', 'listening', 'http-200', 'connected') or obs['image'] == 'unknown':
            return 'insufficient-evidence', ['unit','listener','http','postgres_tcp','image'], 'Repeat missing checks.'
        if witness == 'issuer-navigation-failed':
            return ('signin-path-failed', ['http','witness'],
                    'Check issuer reachability from the affected client. Verify a fresh sign-in and the assigned role.')
        return ('native-ready', ['image','unit','listener','http','postgres_tcp'],
                'Sign-in is a separate check. TCP reachability does not prove SQL authentication.')


RULES = {'grafana': Grafana}
