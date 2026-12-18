package net.datamancy.platform

import kotlinx.serialization.json.*

/** Private Planka with its own database/role, durable one-time migrations, and local upload storage. */
internal object PlankaRuntime {
    const val FIXTURE_TERMS = "# Private automated test instance\n\nSynthetic test accounts and fixture data only. No public service or human end-user agreement is offered here. This notice does not replace upstream software licenses.\n"

    /** Native db/init.js seeds only the commissioned administrator. Login is by
     * email: Planka's username grammar is narrower than the portable owner login. */
    fun guestSiteInputs(origin: String): Map<String, String> {
        val admin = "{{p0:hex:postgres-admin}}"
        val migration = "{{p0:hex:planka-migration}}"
        val runtime = "{{p0:hex:planka-runtime}}"
        val appKey = "{{p0:hex:planka-secret-key}}"
        val ownerEmail = "{{p0:policy:owner-email}}"
        val ownerPassword = "{{p0:hex:planka-owner}}"
        return mapOf(
            "planka-db-admin.env" to "PGHOST=postgres\nPGUSER=postgres\nPGDATABASE=postgres\nPGPASSWORD=$admin\n" +
                "PGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\n" +
                "PLANKA_MIGRATION_PASSWORD=$migration\nPLANKA_RUNTIME_PASSWORD=$runtime\n",
            "planka-migration.env" to applicationEnvironment(origin, "planka_migrate", migration, appKey,
                sharedPostgres = true, nativeAdmin = "DEFAULT_ADMIN_EMAIL=$ownerEmail\n" +
                    "DEFAULT_ADMIN_NAME={{p0:policy:owner-login}}\nDEFAULT_ADMIN_PASSWORD=$ownerPassword\n"),
            "planka-runtime.env" to applicationEnvironment(origin, "planka", runtime, appKey, sharedPostgres = true),
            "planka-enrollment.env" to "PLANKA_OWNER_EMAIL=$ownerEmail\nPLANKA_OWNER_PASSWORD=$ownerPassword\n",
            "fixture-terms.md" to "{{p0:policy:planka-terms}}")
    }

    /** Release source for the site's existing planka-enroll job. Verify the
     * installed native owner credential stops at the terms challenge; never
     * turn the pending token into a session or record any acceptance. */
    fun guestEnrollmentSource(): String = """
        'use strict';
        const http = require('node:http');
        const crypto = require('node:crypto');
        const fail = () => { throw new Error('Planka owner/terms readback failed'); };
        const request = (method, path, payload) => new Promise((resolve, reject) => {
          const body = payload ? Buffer.from(JSON.stringify(payload)) : null;
          const req = http.request({ hostname: 'planka', port: 1337, method, path, timeout: 10000,
            headers: { Accept: 'application/json', 'User-Agent': 'p0-site-owner-readback',
              ...(body ? { 'Content-Type': 'application/json', 'Content-Length': body.length } : {}) }
          }, res => {
            let size = 0;
            const chunks = [];
            res.on('data', chunk => {
              size += chunk.length;
              if (size > 128 * 1024) {
                reject(new Error('Planka response too large'));
                res.destroy();
              } else chunks.push(chunk);
            });
            res.on('error', reject);
            res.on('end', () => {
              try {
                resolve({ status: res.statusCode, value: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
              } catch (_) { reject(new Error('Invalid native Planka reply')); }
            });
          });
          req.on('timeout', () => req.destroy(new Error('Native Planka timeout')));
          req.on('error', reject);
          req.end(body || undefined);
        });
        (async () => {
          const email = process.env.PLANKA_OWNER_EMAIL;
          const password = process.env.PLANKA_OWNER_PASSWORD;
          if (!email || !/^[a-f0-9]{64}${'$'}/.test(password || '')) fail();
          const terms = await request('GET', '/api/terms', null);
          const item = terms.value?.item;
          if (terms.status !== 200 || item?.language !== 'en-US' ||
              typeof item.content !== 'string' || !item.content.trim() ||
              item.signature !== crypto.createHash('sha256').update(item.content).digest('hex')) fail();
          // Native v2.2.1 checks the password before returning this pending challenge.
          // Deliberately discard the pending token. Only the human UI may accept.
          const login = await request('POST', '/api/access-tokens', { emailOrUsername: email, password });
          const pending = login.value;
          if (login.status !== 403 || pending?.code !== 'E_FORBIDDEN' ||
              pending.step !== 'accept-terms' || pending.message !== 'Terms acceptance required' ||
              typeof pending.pendingToken !== 'string' || pending.pendingToken.length > 1024 ||
              !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+${'$'}/.test(pending.pendingToken) ||
              Object.hasOwn(pending, 'item')) fail();
        })().catch(() => { console.error('Planka site-owner/terms challenge readback failed'); process.exitCode = 1; });
    """.trimIndent() + "\n"

    private fun applicationEnvironment(origin: String, role: String, databasePassword: String, appKey: String,
        sharedPostgres: Boolean, nativeAdmin: String = ""): String {
        val ca = if (sharedPostgres) "NODE_EXTRA_CA_CERTS=/run/secrets/postgres-ca.pem\n" else ""
        val ssl = if (sharedPostgres) "?sslmode=verify-full" else ""
        val database = "DATABASE_URL=postgresql://$role:$databasePassword@postgres:5432/planka$ssl\n"
        return "NODE_ENV=production\nLOG_FILE=/tmp/planka.log\nBASE_URL=$origin\n" +
            (if (sharedPostgres) "SECRET_KEY=$appKey\n$ca$database" else "${database}SECRET_KEY=$appKey\n") +
            nativeAdmin + "OUTGOING_PROXY=http://127.0.0.1:9\n"
    }

}
