package net.datamancy.platform

internal object FireflyCanonical {
    const val databaseCaInput = "firefly-db-ca.pem"

    fun nginxConf(): String = FireflyRuntime.nginxConf().replace("php:9000", "firefly-php:9000")

    internal fun guestDatabaseInputs(origin: String, importerOrigin: String, appKey: String, admin: String,
        runtime: String, migration: String, ownerEmail: String, ownerSub: String, issuer: String,
        generation: String, importerClientId: String, native: Boolean = false): Map<String, String> {
        fun env(user: String, password: String) = databaseAppEnv(appKey, origin, "postgres", user, password, true, !native, ownerEmail) +
            (if (native) "COOKIE_NAME=__Host-firefly_app\n" else "")
        val migrate = env("firefly_migration", migration)
        return mapOf(
        "firefly-runtime.env" to env("firefly_runtime", runtime),
        "firefly-migration.env" to migrate,
        "firefly-onboarding.env" to migrate + (if (native) "P0_FINANCE_OWNER_PASSWORD={{p0:hex:finance-owner-native}}\n" else "P0V3_OWNER_SUB=$ownerSub\nP0V3_OWNER_ISSUER=$issuer\n") +
            "P0V3_ORIGINAL_GENERATION=$generation\nP0V3_IMPORTER_CLIENT_ID=$importerClientId\n",
        "firefly-db-admin.env" to "PGHOST=postgres\nPGUSER=postgres\nPGDATABASE=postgres\nPGPASSWORD=$admin\n" +
            "PGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\n" +
            "FIREFLY_RUNTIME_PASSWORD=$runtime\nFIREFLY_MIGRATION_PASSWORD=$migration\n",
        "firefly-users.php" to nativeUsersScript(freshRemoteSubjects = true, mintImporterClient = true,
            importerOrigin = importerOrigin, siteOwnerIssuer = issuer.takeUnless { native }, nativeSite = native))
    }

    private fun databaseAppEnv(appKey: String, origin: String, host: String, user: String, password: String,
        onboarding: Boolean, remoteSubjects: Boolean,
        siteOwner: String = if (onboarding) "owner@localhost.invalid" else "fixture@localhost.invalid"): String =
        FireflyRuntime.appEnv(appKey, origin, siteOwner, host, user, password,
        tls = true, remoteSubjects = remoteSubjects) +
        "PGSSLROOTCERT=/run/secrets/firefly-db-ca.pem\nPGSSLMODE=verify-full\n" +
        (if (remoteSubjects) "AUTHENTICATION_GUARD_HEADER=HTTP_X_FORWARDED_USER\n" +
            "AUTHENTICATION_GUARD_EMAIL=HTTP_X_FORWARDED_EMAIL\n" +
            "COOKIE_NAME=__Host-firefly_app\n" else "")

    /** Real pinned Firefly v6.7.9 UserRepository::store/Role readback. The image's
     * system:create-first-user is testing-only and prints its password; NEVER use it.
     * Both users have native numeric IDs and one original Keycloak UUID mapping.
     * The protected intent survives any lost ACK; an existing intent is NOT replayed.
     */
    private fun nativeUsersScript(freshRemoteSubjects: Boolean = false, mintImporterClient: Boolean = false,
        importerOrigin: String = "https://firefly-importer.datamancy.net", siteOwnerIssuer: String? = null, nativeSite: Boolean = false): String {
        val d = '$'
        require(!nativeSite || siteOwnerIssuer == null && mintImporterClient)
        val siteOwner = siteOwnerIssuer != null || nativeSite
        require(siteOwnerIssuer == null || freshRemoteSubjects && mintImporterClient &&
            siteOwnerIssuer!!.matches(Regex("https://auth\\.[a-z0-9.-]+/realms/p0v3")))
        val ownerBinding = if (nativeSite) """
                ${d}ownerEmail = getenv('SITE_OWNER'); ${d}ownerPass = getenv('P0_FINANCE_OWNER_PASSWORD');
                ${d}generation = getenv('P0V3_ORIGINAL_GENERATION');
                if (config('auth.defaults.guard') !== 'web' || !filter_var(${d}ownerEmail, FILTER_VALIDATE_EMAIL)
                    || !preg_match('/^[a-f0-9]{64}${d}/D', ${d}ownerPass) || !preg_match('/^q-[a-f0-9]{12}${d}/D', ${d}generation))
                    throw new RuntimeException('Invalid native finance commissioning');
        """.trimIndent() else if (siteOwner) """
                ${d}ownerSub = getenv('P0V3_OWNER_SUB');
                ${d}issuer = getenv('P0V3_OWNER_ISSUER');
                ${d}generation = getenv('P0V3_ORIGINAL_GENERATION');
                if (${d}issuer !== '$siteOwnerIssuer' ||
                    !preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}${d}/D', ${d}ownerSub) ||
                    !preg_match('/^q-[a-f0-9]{12}${d}/D', ${d}generation) ||
                    !filter_var(getenv('SITE_OWNER'), FILTER_VALIDATE_EMAIL) ||
                    config('auth.defaults.guard') !== 'remote_user_guard')
                    throw new RuntimeException('Foreign commissioned finance identity');
                ${d}ownerEmail = ${d}ownerSub; // The native remote guard indexes users.email by verified OIDC sub.
        """.trimIndent() else """
                ${d}ownerEmail = 'owner@localhost.invalid';
                ${d}outsiderEmail = 'outsider@localhost.invalid';
                ${d}ownerPass = getenv('P0V3_OWNER_PASSWORD');
                ${d}outsiderPass = getenv('P0V3_OUTSIDER_PASSWORD');
                ${d}ownerSub = getenv('P0V3_OWNER_SUB');
                ${d}outsiderSub = getenv('P0V3_OUTSIDER_SUB');
                ${d}generation = getenv('P0V3_ORIGINAL_GENERATION');
                if (!preg_match('/^[a-f0-9]{64}$/D', ${d}ownerPass) ||
                    !preg_match('/^[a-f0-9]{64}$/D', ${d}outsiderPass) || ${d}ownerPass === ${d}outsiderPass ||
                    !preg_match('/^[0-9a-f-]{36}$/D', ${d}ownerSub) ||
                    !preg_match('/^[0-9a-f-]{36}$/D', ${d}outsiderSub) || ${d}ownerSub === ${d}outsiderSub ||
                    !preg_match('/^q-[a-f0-9]{12}$/D', ${d}generation)) throw new RuntimeException('Foreign identity binding');
                ${if (freshRemoteSubjects) "${d}ownerEmail = ${d}ownerSub; ${d}outsiderEmail = ${d}outsiderSub;" else ""}
        """.trimIndent()
        val outsiderStore = if (siteOwner) "" else """
                ${d}stage = 'owner-password';
                ${d}owner->password = Illuminate\Support\Facades\Hash::make(${d}ownerPass); ${d}owner->save();
                // Native registration creates users with NO global owner role; do not grant outsider owner.
                ${d}stage = 'outsider-store';
                ${d}outsider = ${d}repository->store(['blocked' => false, 'email' => ${d}outsiderEmail]);
                ${d}stage = 'outsider-password';
                ${d}outsider->password = Illuminate\Support\Facades\Hash::make(${d}outsiderPass); ${d}outsider->save();
        """.trimIndent()
        val outsiderGroup = if (siteOwner) "" else """
                ${d}stage = 'outsider-group-create';
                ${d}outsiderGroup = ${d}factory->create(['title' => ${d}outsiderEmail, 'user' => ${d}outsider]);
                ${d}stage = 'outsider-group-bind';
                ${d}outsider->user_group_id = ${d}outsiderGroup->id; ${d}outsider->save();
                ${d}stage = 'outsider-readback';
                ${d}outsider = ${d}repository->findByEmail(${d}outsiderEmail);
        """.trimIndent()
        val outsiderReadback = if (siteOwner) "" else """
                    || ${d}outsider === null || ${d}owner->id === ${d}outsider->id || ${d}outsider->hasRole('owner') ||
                    ${d}outsider->blocked || ${d}outsider->getAdministrationId() !== ${d}outsiderGroup->id ||
                    ${d}ownerGroup->id === ${d}outsiderGroup->id ||
                    ${d}outsider->groupMemberships()->where('user_group_id', ${d}outsiderGroup->id)->count() !== 1 ||
                    ${d}outsider->groupMemberships()->where('user_group_id', ${d}ownerGroup->id)->exists() ||
                    !Illuminate\Support\Facades\Hash::check(${d}ownerPass, ${d}owner->password) ||
                    !Illuminate\Support\Facades\Hash::check(${d}outsiderPass, ${d}outsider->password)
        """.trimIndent()
        return """
            <?php
            declare(strict_types=1);
            error_reporting(0); ini_set('display_errors', '0'); ini_set('log_errors', '0'); umask(0077);
            ob_start(static fn (string ${d}output): string => '');
            ${d}stage = 'bootstrap';
            try {
                require '/var/www/html/vendor/autoload.php';
                ${d}app = require '/var/www/html/bootstrap/app.php';
                // The native repository can log caught database exceptions with bound values.
                // Only this one-shot uses the null logger, before providers boot.
                ${d}app->afterBootstrapping(Illuminate\Foundation\Bootstrap\LoadConfiguration::class, static function (${d}app): void {
                    ${d}silent = ['driver' => 'monolog', 'handler' => Monolog\Handler\NullHandler::class];
                    ${d}app['config']->set([
                        'logging.default' => 'p0_users_init',
                        'logging.channels.p0_users_init' => ${d}silent,
                        'logging.channels.audit' => ${d}silent,
                    ]);
                });
                ${d}app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
                ${d}stage = 'identity-binding';
                $ownerBinding
                ${d}stage = 'repository-preflight';
                ${d}repository = app(FireflyIII\Repositories\User\UserRepositoryInterface::class);
                if (${d}repository->count() !== 0 || ${d}repository->getRole('owner') === null ||
                    ${d}repository->findByEmail(${d}ownerEmail) !== null${if (siteOwner) "" else
                        " || ${d}repository->findByEmail(${d}outsiderEmail) !== null"})
                    throw new RuntimeException('Original users already exist or owner role absent');
                ${d}stage = 'intent-preflight';
                ${d}root = '/var/www/html/storage';
                if (!is_dir(${d}root) || is_link(${d}root)) throw new RuntimeException('Foreign native state volume');
                ${d}intent = ${d}root . '/p0v3-original-users-intent.json';
                ${d}receipt = ${d}root . '/p0v3-original-users-receipt.json';
                if (file_exists(${d}intent) || file_exists(${d}receipt)) throw new RuntimeException('Retained uncertain user intent');
                ${d}stage = 'intent-create';
                ${d}fp = fopen(${d}intent, 'x');
                if (${d}fp === false) throw new RuntimeException('No durable exclusive user intent');
                ${d}stage = 'intent-write';
                ${d}body = json_encode(['generation' => ${d}generation, ${if (nativeSite) "'guard' => 'web'," else "'ownerSub' => ${d}ownerSub,"}
                    ${if (nativeSite) "" else if (siteOwner) "'issuer' => ${d}issuer," else "'outsiderSub' => ${d}outsiderSub, " +
                    "'ownerPasswordSha256' => hash('sha256', ${d}ownerPass), 'outsiderPasswordSha256' => hash('sha256', ${d}outsiderPass),"}
                    'attempted' => true], JSON_THROW_ON_ERROR);
                if (fwrite(${d}fp, ${d}body) !== strlen(${d}body) || !fflush(${d}fp) || !fsync(${d}fp))
                    throw new RuntimeException('Intent persistence uncertain');
                fclose(${d}fp);
                ${d}stage = 'intent-directory';
                ${d}directory = fopen(${d}root, 'r');
                if (${d}directory === false || !fsync(${d}directory))
                    throw new RuntimeException('Original intent directory durability uncertain');
                fclose(${d}directory);
                // The native repository's store attaches exactly the existing owner role.
                ${d}stage = 'owner-store';
                ${d}owner = ${d}repository->store(['blocked' => false, 'email' => ${d}ownerEmail, 'role' => 'owner']);
                ${if (nativeSite) "${d}owner->password = Illuminate\\Support\\Facades\\Hash::make(${d}ownerPass); ${d}owner->save();" else ""}
                $outsiderStore
                // The official UserGroupFactory creates the required administration
                // and its OWNER membership, independent of the global owner role.
                ${d}stage = 'owner-group-create';
                ${d}factory = app(FireflyIII\Factory\UserGroupFactory::class);
                ${d}ownerGroup = ${d}factory->create(['title' => ${d}ownerEmail, 'user' => ${d}owner]);
                ${d}stage = 'owner-group-bind';
                ${d}owner->user_group_id = ${d}ownerGroup->id; ${d}owner->save();
                $outsiderGroup
                ${d}stage = 'users-readback';
                ${d}owner = ${d}repository->findByEmail(${d}ownerEmail);
                if (${d}repository->count() !== ${if (siteOwner) 1 else 2} || ${d}owner === null ||
                    !${d}owner->hasRole('owner') || ${d}owner->blocked ||
                    ${d}owner->getAdministrationId() !== ${d}ownerGroup->id ||
                    ${d}owner->groupMemberships()->where('user_group_id', ${d}ownerGroup->id)->count() !== 1
                    $outsiderReadback)
                    throw new RuntimeException('Native original user/role readback denied');
                ${if (siteOwner) """
                // In v6.7.9 ->hasSpecificRoleInGroup() hands an enum object to implode(),
                // not its backing string. Read the exact role through the native
                // membership relation instead; FULL is not a substitute for OWNER.
                ${d}stage = 'owner-group-role';
                if (!${d}owner->groupMemberships()->where('user_group_id', ${d}ownerGroup->id)
                    ->whereHas('userRole', static fn (${d}role) => ${d}role->where('title', FireflyIII\Enums\UserRoleEnum::OWNER->value))
                    ->exists())
                    throw new RuntimeException('Native original owner membership role denied');
                """.trimIndent() else ""}
                ${if (nativeSite) nativeMemberRoster() else ""}
                ${if (mintImporterClient) """
                // Pinned Passport 13.9 public PKCE client; native row must exist
                // before the user intent can receive its successful receipt.
                ${d}stage = 'passport-preflight';
                ${d}clientId = getenv('P0V3_IMPORTER_CLIENT_ID');
                if (!preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}${d}/D', ${d}clientId) ||
                    app(Laravel\Passport\Client::class)->newQuery()->find(${d}clientId) !== null)
                    throw new RuntimeException('Importer client identity collision');
                ${d}stage = 'passport-save';
                ${d}client = app(Laravel\Passport\Client::class);
                ${d}client->id = ${d}clientId;
                ${d}client->name = 'P0 fresh manual-file importer';
                ${d}client->secret = null;
                ${d}client->provider = null;
                ${d}client->redirect_uris = ['$importerOrigin/callback'];
                ${d}client->grant_types = ['authorization_code'];
                ${d}client->revoked = false;
                ${d}client->save();
                ${d}stage = 'passport-readback';
                ${d}client = app(Laravel\Passport\Client::class)->newQuery()->find(${d}clientId);
                if (${d}client === null || ${d}client->confidential() || ${d}client->revoked ||
                    ${d}client->redirect_uris !== ['$importerOrigin/callback'] ||
                    ${d}client->grant_types !== ['authorization_code']${if (siteOwner) " || ${d}client->skipsAuthorization(${d}owner, [])" else ""})
                    throw new RuntimeException('Native importer client policy mismatch');
                """.trimIndent() else ""}
                ${d}stage = 'receipt-create';
                ${d}fp = fopen(${d}receipt, 'x');
                if (${d}fp === false) throw new RuntimeException('Protected native user receipt uncertain');
                ${d}stage = 'receipt-write';
                ${d}body = json_encode(['generation' => ${d}generation,
                    ${if (nativeSite) "'nativeMembers' => ${d}memberIds," else "'ownerSub' => ${d}ownerSub,"} 'ownerId' => ${d}owner->id, 'ownerGroupId' => ${d}ownerGroup->id,
                    'ownerRole' => 'owner', ${if (nativeSite) "'importerClientId' => ${d}clientId" else if (siteOwner) "'issuer' => ${d}issuer, 'importerClientId' => ${d}clientId" else
                        "'outsiderSub' => ${d}outsiderSub, 'outsiderId' => ${d}outsider->id, 'outsiderGroupId' => ${d}outsiderGroup->id, 'outsiderRole' => 'user'"}], JSON_THROW_ON_ERROR);
                if (fwrite(${d}fp, ${d}body) !== strlen(${d}body) || !fflush(${d}fp) || !fsync(${d}fp))
                    throw new RuntimeException('Original native ID persistence uncertain');
                fclose(${d}fp);
                ${d}stage = 'receipt-directory';
                ${d}directory = fopen(${d}root, 'r');
                if (${d}directory === false || !fsync(${d}directory))
                    throw new RuntimeException('Original receipt directory durability uncertain');
                fclose(${d}directory);
            } catch (Throwable) {
                fwrite(STDERR, "P0-FIREFLY users-init failed stage=${d}stage\n");
                exit(1);
            }
        """.trimIndent().trimStart() + "\n"
    }

    private fun nativeMemberRoster(): String = """
        §stage = 'native-member-enrollment'; §memberIds = []; §groups = [§ownerGroup->id];
        if (getenv('P0_FINANCE_MEMBER') !== false) {
            foreach (['MEMBER','PEER'] as §role) {
                §login = getenv('P0_FINANCE_'.§role); §pass = getenv('P0_FINANCE_'.§role.'_PASSWORD');
                if (!is_string(§login) || !preg_match('/^[a-z][a-z0-9]{2,23}$/D', §login) || !is_string(§pass) || !preg_match('/^[a-f0-9]{64}$/D', §pass)) throw new RuntimeException();
                §email = §login.'@p0.invalid';
                if (§repository->findByEmail(§email) !== null) throw new RuntimeException();
                §member = §repository->store(['blocked' => false, 'email' => §email]);
                §group = §factory->create(['title' => §email, 'user' => §member]);
                §member->user_group_id = §group->id; §member->password = Illuminate\Support\Facades\Hash::make(§pass); §member->save();
                §member->refresh();
                if (§member->hasRole('owner') || §member->blocked || §member->getAdministrationId() !== §group->id || in_array(§group->id, §groups, true)
                    || §member->groupMemberships()->count() !== 1 || !Illuminate\Support\Facades\Hash::check(§pass, §member->password)) throw new RuntimeException();
                §memberIds[] = §member->id; §groups[] = §group->id;
            }
        }
        if (§repository->count() !== 1 + count(§memberIds)) throw new RuntimeException();
    """.trimIndent().replace('§', '$')

}
