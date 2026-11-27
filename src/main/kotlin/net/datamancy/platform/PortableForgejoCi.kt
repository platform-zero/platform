package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

/** Ordinary private CI enrollment/owner lifecycle; no qualification job is requested.
 * The distinct account, private server credentials and native readiness are independently
 * checked. This does not use historical Forgejo paths or a caller-supplied backend URI. */
internal class PortableForgejoCi private constructor(private val host: PortableHostRuntime,
    private val release: PortableReleaseInputs, private val bundle: GenerationBundle,
    private val account: PortableCiAccountDescriptor, private val bundleSha: String) {
    private val context = host.context
    private val root = host.generationRoot
    private val plan = requireNotNull(bundle.request.forgejoCi)
    private val run = requireNotNull(plan.portableRun)
    private val accountRoot = Path.of(run.accountRoot)
    private val prefix = run.unitPrefix
    private val python = PortableReleaseInputProducer.hostArtifact(context,"python3").path
    private val stageDir = root.resolve("ci-native")
    private val order = listOf("$prefix-internal-network.service", "$prefix-egress-network.service",
        "$prefix-transport.service", "$prefix-guard.service", "$prefix-runner.service")
    private val units by lazy { ForgejoCiNativeUnits.renderPortable(plan,context,release) }

    @Serializable private data class Episode(val binding: PortableRunBinding, val bundleSha256: String, val episode: String,
        val ordinal: Int, val action: String)
    @Serializable private data class Acknowledgement(val intentSha256: String, val exitCode: Int, val outputSha256: String)
    @Serializable private data class Complete(val intentSha256: String, val members: Map<String,String>, val registrationSha256: String)
    @Serializable private data class Registration(val id: Long, val uuid: String, val fileSha256: String)
    @Serializable private data class ColdCi(val run: PortableRunBinding, val bundleSha256: String, val episode: String,
        val repository: String, val commit: String, val runnerId: Long, val runnerUuid: String,
        val stoppedSha256: String, val accountFilesSha256: String, val files: Map<String,String>, val queue: SourceQueue)
    @Serializable private data class SourceQueue(val binding: PortableRunBinding, val bundleSha256: String,
        val episode: String, val postgresCid: String, val forgejoCid: String, val forgejoStopSha256: String,
        val runnerStopSha256: String, val database: QueueCensus)
    private fun current(episode: String): PortableOwnerEpisodes.Entry = PortableOwnerEpisodes.current(root).also {
        require(it.episode.episodeId == episode && it.episode.binding == context.binding && it.episode.bundleSha256 == bundleSha &&
            it.episode.ownerPid == ProcessHandle.current().pid() && !it.episode.recovered)
        host.requireOwnerLocks(it.episode.ownerPid,it.episode.ownerStartTicks)
    }
    private fun episodeDir(ordinal: Int) = stageDir.resolve("episode-$ordinal")
    private fun newDir(path: Path) {
        ReleasePrivateFiles.directory(path.parent)
        Files.createDirectory(path, ownerDir)
        ReleasePrivateFiles.sync(path.parent)
    }
    private fun hash(text: String) = ReleaseLocks.sha256(text.encodeToByteArray())
    private fun accountCommand(arguments: List<String>, timeout: Long = 30, input: ByteArray? = null): RuntimeCommandResult {
        val argv = listOf(host.tool("sudo").path,"-n","-u",account.name,"--",python,"-I","-c",EXEC,
            account.home,account.runtimeDir) + arguments
        return PortableHostCommand(argv,mapOf("LANG" to "C")).run(timeout,131072,input)
    }
    private fun helper(script: String, args: List<String> = emptyList(), input: ByteArray? = null): RuntimeCommandResult =
        accountCommand(listOf(python,"-I","-c",script) + args,30,input)
    private fun manager(vararg args: String, timeout: Long = 40) =
        accountCommand(listOf(host.tool("systemctl").path,"--user","--no-pager") + args,timeout)
    private fun podman(args: List<String>, timeout: Long = 40, input: ByteArray? = null) =
        accountCommand(listOf(host.tool("podman").path,"--remote=false") + args,timeout,input)
    private fun ok(result: RuntimeCommandResult): String = result.output.also { require(result.exitCode == 0) { "Selected CI account operation failed" } }

    private fun step(dir: Path, name: String, effect: () -> RuntimeCommandResult): RuntimeCommandResult {
        require(name.matches(Regex("[a-z0-9][a-z0-9-]{0,110}")))
        val payload = "$bundleSha|${dir.fileName}|$name\n".encodeToByteArray()
        ReleasePrivateFiles.save(dir.resolve("$name.intent.json"),payload)
        val observed = effect()
        val ack = Acknowledgement(ReleaseLocks.sha256(payload),observed.exitCode,hash(observed.output))
        ReleasePrivateFiles.save(dir.resolve("$name.ack.json"),encode(Acknowledgement.serializer(),ack))
        require(observed.exitCode == 0) { "Selected CI $name returned failure; retain original ACK" }
        return observed
    }

    private fun authenticatedUpstream(entry: PortableOwnerEpisodes.Entry,
        serving: (String,String,RuntimeStore) -> Unit): PortableForgejoFreshUpstream {
        val routes = PortablePrivateRoutes.from(context)
        require(routes.host("forgejo") == run.forgejoHost)
        val spec = bundle.members.single().spec
        val owner = PortableRouteOwnerProof(host,bundle,bundleSha).requireServing("caddy")
        serving("caddy",owner.start.containerId,spec.store)
        val forgejo = spec.processes.single { it.id == "forgejo" && !it.oneShot }
        val launch = portableLaunch(host,bundle,entry,forgejo.id)
        PortableOwnerReadback(host).requireServing(spec,forgejo,launch,bundle.members.single().runtimeFingerprint)
        serving(forgejo.id,launch.containerId,spec.store)
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
        val reader = CanonicalCaddyServedLeafReadback.portable(context,bundle,bundleSha,manifest)
        val leaf = reader.verify(run.forgejoHost)
        val record = json.decodeFromString<CaddyServedLeafReadback>(ReleasePrivateFiles.read(Path.of(leaf.path),8192)
            .also { require(ReleaseLocks.sha256(it) == leaf.sha256) }.decodeToString(throwOnInvalidSequence = true))
        val route = CanonicalPrivateIngressTrust.project(manifest,spec,routes).getValue(run.forgejoHost)
        val ca = if (route.mode == PrivateIngressTrustMode.POST_START_CADDY_CA)
            Path.of(CanonicalCaddyInternalCaCustody.portable(context,bundle,bundleSha,manifest).activationInput().path)
        else context.memberRoot.resolve("inputs").resolve(requireNotNull(route.caInput))
        val bytes = ReleasePrivateFiles.read(ca,65536)
        require(ReleaseLocks.sha256(bytes) == record.caSha256)
        return PortableForgejoFreshUpstream(reader.verifiedPrivateEndpoint(run.forgejoHost),run.forgejoHost,bytes,
            record.servedLeafDerSha256,owner.start.containerId,launch.containerId)
    }
    private fun guardSource(sub: Pair<Long,Long>): ByteArray {
        val original = requireNotNull(javaClass.getResourceAsStream("/runtime/forgejo_ci_socket_guard.py"))
            .use { it.readNBytes(131073) }
        require(original.size in 1024..131072)
        val source = original.decodeToString(throwOnInvalidSequence = true)
        val substitutions = mapOf("UID = 784" to "UID = ${account.uid}", "os.getegid() != UID" to "os.getegid() != ${account.gid}",
            "forgejo.datamancy.net" to run.forgejoHost, "2_949_120" to sub.first.toString(), "3_014_656" to sub.second.toString(),
            "user-784.slice" to "user-${account.uid}.slice", "/run/user/784/podman/podman.sock" to account.backendSocket,
            "f\"/home/webservices-lab-ci-runner/.local/share/p0v3-ci/{generation}\"" to "\"${run.accountRoot}\"",
            "f\"p0v3-ci-{generation}-internal\"" to "\"$prefix-internal\"")
        var rendered = source
        for ((old,new) in substitutions) {
            require(old in rendered) { "Packaged guard needs a compatible portable projection" }
            rendered = rendered.replace(old,new)
        }
        require("forgejo.datamancy.net" !in rendered && "/home/webservices-lab-ci-runner" !in rendered)
        return rendered.encodeToByteArray()
    }
    private fun prepareAccount(dir: Path, upstream: PortableForgejoFreshUpstream) {
        val sub = subUid(account)
        val transport = PrivateWebPki.generateSelected("forgejo",listOf("forgejo",run.forgejoHost),dir) { cwd,args ->
            val openssl = host.tool("openssl").path
            val cmd = ProcessBuilder(listOf(openssl) + args).directory(cwd.toFile())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD)
            cmd.environment().clear()
            val child = cmd.start()
            try { require(child.waitFor(60,TimeUnit.SECONDS) && child.exitValue() == 0) { "Selected CI TLS source failed" } }
            finally { if (child.isAlive) child.destroyForcibly() }
        }
        val files = linkedMapOf(
            "runner-config.yaml" to ReleasePrivateFiles.read(root.resolve("ci/runner-config.yaml"),65536),
            "transport-ca.pem" to transport.getValue("ca.pem").encodeToByteArray(),
            "transport-leaf.pem" to transport.getValue("web.pem").encodeToByteArray(),
            "transport-leaf-key.pem" to transport.getValue("web-key.pem").encodeToByteArray(),
            "transport-upstream-ca.pem" to upstream.ca,
            "transport-Caddyfile" to ForgejoCiTransportSource.configPortable(run,"/etc/ci/forgejo-ca.pem",upstream.endpoint).encodeToByteArray(),
            "guard.py" to guardSource(sub),
            "guard-config.json" to PortableInstallContract.canonical(buildJsonObject {
                put("schemaVersion",1); put("generation",plan.generation); put("state","$accountRoot/guard-state")
                put("listen",run.guardSocket); put("backend",account.backendSocket); put("image",plan.enrollment.jobImage)
                put("imageId",plan.enrollment.jobImageId); put("network","$prefix-internal")
                put("caMount","$accountRoot/transport-ca.pem:/etc/ssl/certs/p0v3-ci-forgejo-ca.pem:ro"); put("memoryMiB",plan.enrollment.memoryMiB)
            }))
        val all = files.mapKeys { (name,_) -> "files/$name" } + units.mapKeys { (name,_) -> "units/$name" }.mapValues { it.value.encodeToByteArray() }
        val expected = all.mapValues { (_,bytes) -> ReleaseLocks.sha256(bytes) }
        val b64 = Base64.getEncoder()
        val input = buildJsonObject { all.forEach { (name,bytes) -> put(name,b64.encodeToString(bytes)) } }.toString().encodeToByteArray()
        try { step(dir,"account-stage") { helper(STAGE,listOf(account.home,run.accountRoot,account.uid.toString(),prefix),input) } }
        finally { input.fill(0); files.getValue("transport-leaf-key.pem").fill(0) }
        ReleasePrivateFiles.save(stageDir.resolve("account-files.json"),encodeMap(expected))
        checkAccount(upstream)
    }
    private fun checkAccount(upstream: PortableForgejoFreshUpstream? = null) {
        val expected = json.decodeFromString<Map<String,String>>(ReleasePrivateFiles.read(stageDir.resolve("account-files.json"),32768).decodeToString())
        require(expected.keys == units.keys.map { "units/$it" }.toSet() + setOf("runner-config.yaml","transport-ca.pem",
            "transport-leaf.pem","transport-leaf-key.pem","transport-upstream-ca.pem","transport-Caddyfile","guard.py","guard-config.json").map { "files/$it" })
        val actual = ok(helper(HASH_STAGE,listOf(account.home,run.accountRoot) + expected.keys.sorted())).trim().lines()
        require(actual == expected.toSortedMap().values.toList() && actual.all(PortableInstallContract.digest::matches)) { "Portable CI account bytes changed" }
        for ((name,text) in units) require(expected.getValue("units/$name") == hash(text))
        if (upstream != null) require(expected.getValue("files/transport-Caddyfile") == hash(
            ForgejoCiTransportSource.configPortable(run,"/etc/ci/forgejo-ca.pem",upstream.endpoint)) &&
            expected.getValue("files/transport-upstream-ca.pem") == ReleaseLocks.sha256(upstream.ca)) {
            "Current private Forgejo endpoint differs from original CI transport custody"
        }
    }

    private fun verifyEngine() {
        val info = Json.parseToJsonElement(ok(podman(listOf("info","--format","json")))).jsonObject
        val store = info.getValue("store").jsonObject
        require(info.getValue("host").jsonObject.getValue("security").jsonObject.getValue("rootless").jsonPrimitive.boolean &&
            store.getValue("graphRoot").jsonPrimitive.content == "${account.home}/.local/share/containers/storage" &&
            store.getValue("runRoot").jsonPrimitive.content == "${account.runtimeDir}/containers") { "Foreign rootless CI engine or storage" }
    }
    private fun imageStage(dir: Path, ordinal: Int) {
        for ((name,item) in mapOf("job" to plan.jobArchive,"transport" to requireNotNull(plan.transportImage),"runner" to requireNotNull(plan.runnerImage))) {
            val exists = podman(listOf("image","exists",item.expectedImageId))
            require(exists.exitCode in 0..1 && exists.output.isBlank())
            if (exists.exitCode == 1) {
                require(ordinal == 1) { "Original CI image missing after clean STOP; no replay" }
                step(dir,"load-$name") { podman(listOf("image","load","--input",item.archive.path),900) }
            }
            val inspected = Json.parseToJsonElement(ok(podman(listOf("image","inspect",item.expectedImageId)))).jsonArray.single().jsonObject
            require(inspected.getValue("Id").jsonPrimitive.content.removePrefix("sha256:") == item.expectedImageId.removePrefix("sha256:") &&
                inspected.getValue("Digest").jsonPrimitive.content == item.expectedManifestDigest &&
                inspected.getValue("Os").jsonPrimitive.content == "linux" && inspected.getValue("Architecture").jsonPrimitive.content == "amd64")
        }
    }
    private fun registration(): Registration {
        val raw = ok(helper(REGISTRATION,listOf("$accountRoot/.runner",account.uid.toString(),prefix,"https://${run.forgejoHost}/",
            "p0v3-rootless-oci:docker://${plan.enrollment.jobImage}"))).trim()
        return json.decodeFromString<Registration>(raw).also {
            require(it.id > 0 && it.uuid.matches(Regex("[a-f0-9-]{32,36}")) && PortableInstallContract.digest.matches(it.fileSha256))
        }
    }
    private fun register(dir: Path, seed: ByteArray): Registration {
        require(token(seed)) { "Original local Forgejo registration token has an invalid format" }
        val input = "https://${run.forgejoHost}/\n".encodeToByteArray() + seed + "\n$prefix\n".encodeToByteArray()
        try {
            step(dir,"registration") {
                // Registration joins only the already verified internal bridge and can resolve only
                // its private Forgejo transport alias. Keep .runner 0600 and token off argv/output.
                podman(listOf("run","--rm","--pull=never","--name","$prefix-register","--network","$prefix-internal",
                    "--cap-drop=ALL","--security-opt=no-new-privileges","--pids-limit=64","--memory=256m","--memory-swap=256m",
                    "--user","0:0","--volume","$accountRoot/registration-stage:$accountRoot:rw",
                    "--volume","$accountRoot/runner-config.yaml:$accountRoot/runner-config.yaml:ro",
                    "--volume","$accountRoot/transport-ca.pem:$accountRoot/transport-ca.pem:ro","--env","SSL_CERT_FILE=$accountRoot/transport-ca.pem",
                    "--entrypoint","/bin/sh","--interactive",requireNotNull(plan.runnerImage).expectedImageId,
                    "-c","umask 077; exec /usr/local/bin/forgejo-runner --config \"\$1\" register","--","$accountRoot/runner-config.yaml"),90,input)
            }
        } finally { seed.fill(0); input.fill(0) }
        step(dir,"registration-adopt") { helper(ADOPT_REGISTRATION,listOf("$accountRoot/registration-stage/.runner","$accountRoot/.runner")) }
        return registration().also { ReleasePrivateFiles.save(stageDir.resolve("registration.json"),encode(Registration.serializer(),it)) }
    }

    private fun properties(unit: String): Map<String,String> {
        val lines = ok(manager("show","--property=Id,LoadState,ActiveState,MainPID,FragmentPath,DropInPaths,NeedDaemonReload",unit)).trimEnd().lines()
        val fields = lines.associate { line -> line.split('=',limit=2).let { require(it.size==2); it[0] to it[1] } }
        require(fields.size == lines.size && fields["Id"] == unit && fields["LoadState"] == "loaded" &&
            fields["DropInPaths"] == "" && fields["NeedDaemonReload"] == "no")
        val fragment = Path.of(fields.getValue("FragmentPath"))
        val selected = if (unit.endsWith("-guard.service")) Path.of(account.home).resolve(".config/systemd/user/$unit")
            else Path.of(account.runtimeDir).resolve("systemd/generator/$unit")
        require(fragment == selected) { "Unselected rootless CI generated unit fragment" }
        return fields
    }
    private fun serving(unit: String): String {
        val status = properties(unit)
        require(status["ActiveState"] == "active")
        if (unit.endsWith("-network.service")) {
            val network = unit.removeSuffix("-network.service")
            val data = Json.parseToJsonElement(ok(podman(listOf("network","inspect",network)))).jsonArray.single().jsonObject
            require(data.getValue("name").jsonPrimitive.content == network && data.getValue("driver").jsonPrimitive.content == "bridge" &&
                data.getValue("internal").jsonPrimitive.boolean == network.endsWith("-internal"))
            return data.getValue("id").jsonPrimitive.content.also { require(it.matches(Regex("[a-f0-9]{12,64}"))) }
        }
        val pid = status.getValue("MainPID").toLong().also { require(it > 1) }
        if (unit.endsWith("-guard.service")) {
            val inode = ok(helper(SOCKET,listOf(run.guardSocket,account.uid.toString()))).trim().toLong().also { require(it > 0) }
            return "$pid:$inode"
        }
        val name = unit.removeSuffix(".service")
        val data = Json.parseToJsonElement(ok(podman(listOf("container","inspect",name)))).jsonArray.single().jsonObject
        val transport = unit.endsWith("-transport.service")
        val expected = if (transport) requireNotNull(plan.transportImage) else requireNotNull(plan.runnerImage)
        val state = data.getValue("State").jsonObject
        val config = data.getValue("HostConfig").jsonObject
        val networking = data.getValue("NetworkSettings").jsonObject.getValue("Networks").jsonObject
        require(state.getValue("Running").jsonPrimitive.boolean && data.getValue("Image").jsonPrimitive.content == expected.expectedImageId &&
            networking.keys == (if (transport) setOf("$prefix-internal","$prefix-egress") else setOf("$prefix-internal")) &&
            !config.getValue("Privileged").jsonPrimitive.boolean && config.getValue("PidsLimit").jsonPrimitive.long == if (transport) 64L else 128L)
        require(if (transport) networking.getValue("$prefix-internal").jsonObject.getValue("Aliases").jsonArray.any { it.jsonPrimitive.content == run.forgejoHost }
            else data.getValue("Config").jsonObject.getValue("Env").jsonArray.any { it.jsonPrimitive.content == "DOCKER_HOST=unix:///run/p0v3-ci/guard.sock" })
        val mounts = data.getValue("Mounts").jsonArray.map { it.jsonObject }
        val sources = if (transport) setOf("transport-Caddyfile","transport-leaf.pem","transport-leaf-key.pem","transport-upstream-ca.pem")
            else setOf(".runner","runner-config.yaml","guard.sock","transport-ca.pem")
        require(mounts.size == sources.size && mounts.map { it.getValue("Source").jsonPrimitive.content }.toSet() == sources.map { "$accountRoot/$it" }.toSet() &&
            mounts.none { it.getValue("RW").jsonPrimitive.boolean })
        return "$pid:${data.getValue("Id").jsonPrimitive.content.also { require(it.matches(Regex("[a-f0-9]{64}"))) }}"
    }

    fun start(episode: String, serving: (String,String,RuntimeStore) -> Unit) {
        val entry = current(episode)
        val ordinal = entry.episode.ordinal
        val upstream = authenticatedUpstream(entry,serving)
        val previousProof = if (ordinal == 1) {
            requireLocalInitialInputs()
            newDir(stageDir)
            null
        } else {
            val previous = PortableOwnerEpisodes.list(root).single { it.episode.ordinal == ordinal-1 }.episode.episodeId
            requireRestartAdmission(previous)
            PortableForgejoFreshIssuer.requireOriginal(host,release,bundle)
        }
        val dir = episodeDir(ordinal)
        newDir(dir)
        val intent = encode(Episode.serializer(),Episode(context.binding,bundleSha,episode,ordinal,"start"))
        ReleasePrivateFiles.save(dir.resolve("start.intent.json"),intent)
        verifyEngine()
        imageStage(dir,ordinal)
        val issued = if (ordinal == 1) PortableForgejoFreshIssuer.issue(host,release,bundle,episode,upstream) else null
        issued?.proof?.let { require(it.repositoryId > 0 && it.repository == release.ci.repository && it.commit == release.ci.trustedCommit) }
        if (ordinal == 1) prepareAccount(dir,upstream) else checkAccount(upstream)
        step(dir,"manager-reload") { manager("daemon-reload") }
        val marks = linkedMapOf<String,String>()
        for (unit in order.dropLast(1)) {
            step(dir,"start-${unit.removeSuffix(".service")}") { manager("start",unit,timeout=220) }
            marks[unit] = this.serving(unit)
        }
        val registration = if (issued != null) {
            val pin = issued.registrationToken
            val seed = ReleasePrivateFiles.read(PortableHostRuntime.cleanPath(pin.path),4096)
            try {
                require(token(seed) && ReleaseLocks.sha256(seed) == pin.sha256) { "Original local CI registration seed changed" }
                register(dir,seed)
            } finally { seed.fill(0) }
        } else registration().also {
            require(it == PortableInstallContract.decodeCanonical<Registration>(ReleasePrivateFiles.read(stageDir.resolve("registration.json"),4096))) {
                "Original CI registration changed; restart cannot re-register"
            }
        }
        val original = if (issued != null) {
            val (_, result) = readRegistrationDatabase(host,release,bundle,entry) { cid ->
                registrationArgv(cid,issued.proof.repository,registration.id,registration.uuid,includeQueue = false)
            }
            require(result.exitCode == 0 && result.output.removeSuffix("\n") ==
                "${issued.repositoryId}|${registration.id}|${registration.uuid}") { "Forgejo did not register the original runner against the issued repository" }
            PortableForgejoFreshIssuer.completeRegistration(host,release,bundle,episode,issued,
                PortableForgejoFreshRegistration(issued.repositoryId,registration.id,registration.uuid))
        } else requireNotNull(previousProof)
        require(original.registration.runnerId == registration.id && original.registration.runnerUuid == registration.uuid)
        val runner = order.last()
        step(dir,"start-${runner.removeSuffix(".service")}") { manager("start",runner,timeout=220) }
        marks[runner] = this.serving(runner)
        ReleasePrivateFiles.save(dir.resolve("start.result.json"),encode(Complete.serializer(),Complete(ReleaseLocks.sha256(intent),marks,registration.fileSha256)))
    }
    private fun complete(dir: Path, kind: String): Complete = PortableInstallContract.decodeCanonical<Complete>(
        ReleasePrivateFiles.read(dir.resolve("$kind.result.json"),32768)).also {
        require(it.intentSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(dir.resolve("$kind.intent.json"),32768)))
    }
    fun requireReady(episode: String) {
        val dir = episodeDir(current(episode).episode.ordinal)
        checkAccount()
        val original = complete(dir,"start")
        require(Files.notExists(dir.resolve("stop.intent.json"),NOFOLLOW_LINKS) && registration().fileSha256 == original.registrationSha256 &&
            original.members == order.associateWith(::serving)) { "Original selected CI READY readback changed" }
    }
    fun requireInitialAdmission() {
        requireLocalInitialInputs()
        PortableForgejoFreshIssuer.requireInitialAdmission(host,release,bundle)
    }

    fun prepareInitialSource() {
        requireLocalInitialInputs()
        PortableForgejoFreshIssuer.prepare(host,release,bundle)
    }

    private fun requireLocalInitialInputs() {
        require(Files.notExists(stageDir,NOFOLLOW_LINKS)) { "Original CI account staging previously attempted" }
        inputsPreflight()
        host.tool("openssl"); host.tool("systemctl"); host.tool("sudo"); host.tool("podman")
        guardSource(subUid(account))
        units.size.also { require(it == 5) }
    }
    private fun inputsPreflight() {
        release.requireContext(context)
        val spec = bundle.members.single().spec
        require(spec.processes.count { !it.oneShot && it.id in setOf("caddy","forgejo") } == 2 &&
            spec.processes.count { it.oneShot && it.id == "forgejo-owner-init" } == 1 &&
            plan.enrollment.repository == release.ci.repository && plan.enrollment.trustedCommit == release.ci.trustedCommit) {
            "The selected original Forgejo bootstrap, CI repository or released commit is absent"
        }
        host.tool("git"); host.tool("python3")
    }

    fun requireRestartAdmission(previousEpisode: String) {
        val original = PortableForgejoFreshIssuer.requireOriginal(host,release,bundle)
        val retained = registration()
        require(original.repositoryId > 0 && original.registration.runnerId == retained.id && original.registration.runnerUuid == retained.uuid)
        checkAccount()
        requireQuiescent(previousEpisode)
    }

    fun stop(episode: String) {
        val ordinal = current(episode).episode.ordinal
        val dir = episodeDir(ordinal)
        val initial = complete(dir,"start")
        val intent = encode(Episode.serializer(),Episode(context.binding,bundleSha,episode,ordinal,"stop"))
        ReleasePrivateFiles.save(dir.resolve("stop.intent.json"),intent)
        for (unit in order.asReversed()) {
            requireStoppable(unit,initial.members.getValue(unit))
            step(dir,"stop-${unit.removeSuffix(".service")}") { manager("stop",unit,timeout=220) }
            stopped(unit)
        }
        // Do not mark a child job terminal solely from runner/guard unit exit.
        requireNoJob()
        ReleasePrivateFiles.save(dir.resolve("stop.result.json"),encode(Complete.serializer(),Complete(ReleaseLocks.sha256(intent),initial.members,initial.registrationSha256)))
    }
    private fun requireStoppable(unit: String, original: String) {
        val state = properties(unit)
        val pid = state.getValue("MainPID").toLong()
        require(pid == 0L || unit.endsWith("-network.service") || pid.toString() == original.substringBefore(':')) {
            "CI unit PID no longer belongs to the original retained episode"
        }
        if (unit.endsWith("-guard.service") && pid > 0) {
            require(ok(helper(SOCKET,listOf(run.guardSocket,account.uid.toString()))).trim() == original.substringAfter(':'))
        }
        if (!unit.endsWith("-guard.service") && !unit.endsWith("-network.service")) {
            val name = unit.removeSuffix(".service")
            val presence = podman(listOf("container","exists",name))
            require(presence.exitCode in 0..1 && presence.output.isBlank())
            if (presence.exitCode == 0) {
                val found = Json.parseToJsonElement(ok(podman(listOf("container","inspect",name)))).jsonArray.single().jsonObject
                require(found.getValue("Id").jsonPrimitive.content == original.substringAfter(':')) { "Foreign running/stopped CI container" }
            }
        }
    }
    private fun requireNoJob() {
        require(ok(podman(listOf("ps","--filter","network=$prefix-internal","--format","{{.ID}}"))).isBlank()) {
            "CI job still owns the private network; preserve uncertain STOP"
        }
        require(ok(helper(GUARD_TERMINAL,listOf("$accountRoot/guard-state"))).isBlank()) { "CI guard effect remains uncertain" }
    }
    private fun stopped(unit: String) {
        val status = properties(unit)
        require(status["ActiveState"] == "inactive" && status["MainPID"] == "0") { "Native CI unit is not terminal" }
        if (!unit.endsWith("-network.service") && !unit.endsWith("-guard.service")) {
            val state = podman(listOf("container","exists",unit.removeSuffix(".service")))
            require(state.output.isBlank() && state.exitCode == 1) { "Original CI container not proved absent" }
        }
        if (unit.endsWith("-guard.service")) require(ok(helper(ABSENT,listOf(run.guardSocket))).isBlank())
    }
    fun requireQuiescent(episode: String) {
        val entry = PortableOwnerEpisodes.list(root).single { it.episode.episodeId == episode }
        require(entry.episode.binding == context.binding && entry.episode.bundleSha256 == bundleSha)
        val dir = episodeDir(entry.episode.ordinal)
        val stop = complete(dir,"stop")
        val start = complete(dir,"start")
        require(stop.members == start.members && stop.registrationSha256 == start.registrationSha256 &&
            registration().fileSha256 == start.registrationSha256)
        order.forEach(::stopped)
        requireNoJob()
    }

    /** Retained reverse STOP callback immediately before stopping postgres. The application
     * and CI runner are already terminal, and the original Postgres CID still serves. */
    fun observeQueueBeforePostgresStop(episode: String) {
        val entry = current(episode)
        require(Files.exists(entry.directory.resolve("stop.intent.json"),NOFOLLOW_LINKS))
        requireQuiescent(episode)
        val pin = bundle.members.single()
        val files = entry.effects(root)
        val ackRaw = ReleasePrivateFiles.read(files.resolve("quadlet-stop-${pin.spec.name}-forgejo.result.json"),8192)
        val ack = json.decodeFromString<QuadletStopResult>(ackRaw.decodeToString(throwOnInvalidSequence=true))
        val stopIntent = ReleasePrivateFiles.read(files.resolve("quadlet-stop-${pin.spec.name}-forgejo.intent.json"),8192)
        val forgejo = pin.spec.processes.single { it.id == "forgejo" && !it.oneShot }
        val forgejoLaunch = portableLaunch(host,bundle,entry,"forgejo")
        require(ack.schemaVersion == 1 && ack.stopped && ack.nativeStopAcknowledged && ack.containerId == forgejoLaunch.containerId &&
            ack.intentSha256 == ReleaseLocks.sha256(stopIntent))
        PortableOwnerCommands(host).requireTerminalUnit(pin.spec,forgejo)
        val inspect = PortableOwnerCommands(host).inspect(pin.spec,forgejo).run()
        require(inspect.exitCode == 0)
        val original = json.parseToJsonElement(inspect.output).jsonArray.single().jsonObject
        val nativeState = original.getValue("State").jsonObject
        require(original.getValue("Id").jsonPrimitive.content == ack.containerId &&
            nativeState.getValue("Running").jsonPrimitive.boolean == false && nativeState.getValue("Status").jsonPrimitive.content == "exited" &&
            nativeState.getValue("Pid").jsonPrimitive.long == 0L)
        val registration = registration()
        val (postgres,nativeRows) = observeQueue(host,release,bundle,entry,release.ci.repository,registration.id,registration.uuid)
        val issued = PortableForgejoFreshIssuer.requireOriginal(host,release,bundle).registration
        require(issued == PortableForgejoFreshRegistration(nativeRows.repositoryId,nativeRows.runnerId,nativeRows.runnerUuid))
        PortableOwnerCommands(host).requireTerminalUnit(pin.spec,forgejo)
        requireQuiescent(episode)
        val directory = episodeDir(entry.episode.ordinal)
        val value = SourceQueue(context.binding,bundleSha,episode,postgres,ack.containerId,ReleaseLocks.sha256(ackRaw),
            ReleaseLocks.sha256(ReleasePrivateFiles.read(directory.resolve("stop.result.json"),32768)),nativeRows)
        ReleasePrivateFiles.save(directory.resolve("queue.result.json"),encode(SourceQueue.serializer(),value))
    }

    /** Captured only after the independently read original CI STOP. Never reads the
     * separately authorized repository PAT or registration seed token into the capsule. */
    fun capture(episode: String, destination: Path): Map<String,Path> {
        requireQuiescent(episode)
        require(destination == root.resolve("kopia-captures").resolve(destination.parent.fileName.toString()).resolve("portable-ci-export") &&
            destination.parent.fileName.toString().matches(Regex("cap-[a-f0-9]{12}")) && Files.notExists(destination,NOFOLLOW_LINKS))
        ReleasePrivateFiles.directory(root.resolve("kopia-captures"))
        ReleasePrivateFiles.directory(destination.parent)
        val original = registration()
        val accountFilePin = ReleaseLocks.sha256(ReleasePrivateFiles.read(stageDir.resolve("account-files.json"),32768))
        val ordinal = PortableOwnerEpisodes.list(root).single { it.episode.episodeId == episode }.episode.ordinal
        val dir = episodeDir(ordinal)
        val stopped = ReleaseLocks.sha256(ReleasePrivateFiles.read(dir.resolve("stop.result.json"),32768))
        val queue = PortableInstallContract.decodeCanonical<SourceQueue>(ReleasePrivateFiles.read(dir.resolve("queue.result.json"),32768))
        val owner = PortableOwnerEpisodes.list(root).single { it.episode.episodeId == episode }
        val terminal = PortableOwnerEpisodes.read<PortableOwnerTerminal>(owner.directory.resolve("terminal.json"))
        require(terminal.episode == owner.episode && queue.binding == context.binding && queue.bundleSha256 == bundleSha && queue.episode == episode &&
            queue.runnerStopSha256 == stopped && queue.database.runnerId == original.id && queue.database.runnerUuid == original.uuid &&
            terminal.stoppedCids["postgres"] == queue.postgresCid && terminal.stoppedCids["forgejo"] == queue.forgejoCid &&
            queue.forgejoStopSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(owner.effects(root).resolve(
                "quadlet-stop-${bundle.members.single().spec.name}-forgejo.result.json"),8192)))
        val fields = json.parseToJsonElement(ok(helper(COLD_EXPORT,listOf(accountRoot.toString())))).jsonObject
        require(fields.keys == RECOVERY_NAMES - "manifest.json")
        val decoded = fields.mapValues { (_,v) -> Base64.getDecoder().decode(v.jsonPrimitive.content).also { require(it.size in 1..65536) } }
        try {
            require(ReleaseLocks.sha256(decoded.getValue("registration.json")) == original.fileSha256)
            val hashes = decoded.mapValues { (_,b) -> ReleaseLocks.sha256(b) }
            val metadata = ColdCi(context.binding,bundleSha,episode,release.ci.repository,release.ci.trustedCommit,
                original.id,original.uuid,stopped,accountFilePin,hashes,queue)
            newDir(destination)
            for ((key,bytes) in decoded) ReleasePrivateFiles.save(destination.resolve(key),bytes)
            ReleasePrivateFiles.save(destination.resolve("manifest.json"),encode(ColdCi.serializer(),metadata))
            requireQuiescent(episode)
            return RECOVERY_NAMES.associate { "$RECOVERY_PREFIX/$it" to destination.resolve(it) }
        } finally { decoded.values.forEach { it.fill(0) } }
    }

    companion object {
        private const val RECOVERY_PREFIX = "controller/ci-portable"
        private val RECOVERY_NAMES = setOf("manifest.json","registration.json","transport-ca.pem","transport-leaf.pem",
            "transport-leaf-key.pem","guard-records.json")
        val RECOVERY_FILES: Set<String> get() = RECOVERY_NAMES.map { "$RECOVERY_PREFIX/$it" }.toSet()

        @Serializable internal data class QueueCensus(val repositoryId: Long, val runnerId: Long, val runnerUuid: String)

        /** Fixed Forgejo 17.0.1 read-only model census. Execute only in an independently
         * admitted exact Postgres CID, with Forgejo writers and all runner polling fenced.
         * A live-but-empty observation is not a capture or runner START authorization. */
        internal fun recoveryCensusArgv(postgresCid: String, repository: String, runnerId: Long, runnerUuid: String): List<String> =
            registrationArgv(postgresCid,repository,runnerId,runnerUuid,includeQueue = true)

        private fun registrationArgv(postgresCid: String, repository: String, runnerId: Long, runnerUuid: String,
            includeQueue: Boolean): List<String> {
            require(PortableInstallContract.digest.matches(postgresCid) && runnerId > 0 &&
                java.util.UUID.fromString(runnerUuid).toString() == runnerUuid)
            val parts = repository.split('/')
            require(parts.size == 2 && parts.all { it.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")) })
            val (owner,name) = parts.map { it.lowercase(java.util.Locale.ROOT) }
            val queueColumns = if (!includeQueue) "" else """,
                    (SELECT count(*) FROM public.action_run WHERE status IS NULL OR status NOT IN (1,2,3,4)),
                    (SELECT count(*) FROM public.action_run_job WHERE status IS NULL OR status NOT IN (1,2,3,4)),
                    (SELECT count(*) FROM public.action_task WHERE status IS NULL OR status NOT IN (1,2,3,4)),
                    (SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid())"""
            val sql = """
                BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
                SET LOCAL statement_timeout = '5s';
                SET LOCAL lock_timeout = '2s';
                SELECT r.id, a.id, a.uuid$queueColumns
                FROM public.action_runner a
                JOIN public.repository r ON a.repo_id = r.id
                JOIN public."user" u ON r.owner_id = u.id
                WHERE a.id = $runnerId AND a.uuid = '$runnerUuid' AND a.owner_id = 0
                  AND u.lower_name = '$owner' AND r.lower_name = '$name' AND r.is_private IS TRUE;
                ROLLBACK;
            """.trimIndent()
            return listOf("exec","--user","postgres",postgresCid,"psql","-X","-q","-A","-t","-w",
                "-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-U","postgres","-d","forgejo","-c",sql)
        }

        internal fun requireRecoveryCensus(command: RuntimeCommandResult, runnerId: Long, runnerUuid: String): QueueCensus {
            require(command.exitCode == 0 && runnerId > 0 && java.util.UUID.fromString(runnerUuid).toString() == runnerUuid)
            val row = command.output.removeSuffix("\n").split('|')
            require(row.size == 7 && row[0].matches(Regex("[1-9][0-9]{0,18}")) && row[1] == runnerId.toString() && row[2] == runnerUuid &&
                row.drop(3) == listOf("0","0","0","0")) { "Forgejo original registration or empty-queue census could not be proved" }
            return QueueCensus(row[0].toLong(),runnerId,runnerUuid)
        }
        private fun portableLaunch(host: PortableHostRuntime, bundle: GenerationBundle, entry: PortableOwnerEpisodes.Entry,
            id: String): QuadletLaunchResult {
            val pin = bundle.members.single()
            val process = pin.spec.processes.single { it.id == id && !it.oneShot }
            val launch = PortableOwnerEpisodes.read<QuadletLaunchResult>(entry.effects(host.generationRoot).resolve(
                "quadlet-launch-${pin.spec.name}-$id.result.json"),8192)
            requireOriginalPortableLaunch(host,pin.spec,process,launch,pin.runtimeFingerprint)
            return launch
        }

        private fun observeQueue(host: PortableHostRuntime, inputs: PortableReleaseInputs, bundle: GenerationBundle, entry: PortableOwnerEpisodes.Entry,
            repository: String, runnerId: Long, runnerUuid: String): Pair<String,QueueCensus> {
            val (cid,result) = readRegistrationDatabase(host,inputs,bundle,entry) {
                recoveryCensusArgv(it,repository,runnerId,runnerUuid)
            }
            return cid to requireRecoveryCensus(result,runnerId,runnerUuid)
        }

        private fun readRegistrationDatabase(host: PortableHostRuntime, inputs: PortableReleaseInputs, bundle: GenerationBundle,
            entry: PortableOwnerEpisodes.Entry, arguments: (String) -> List<String>): Pair<String,RuntimeCommandResult> {
            val pin = bundle.members.single()
            val spec = pin.spec
            host.requireOwnerLocks(entry.episode.ownerPid,entry.episode.ownerStartTicks)
            require(entry.episode.ownerPid == ProcessHandle.current().pid() && entry.episode.binding == host.context.binding &&
                entry.episode.bundleSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(host.generationRoot.resolve("bundle.json"),4194304)) &&
                spec.processes.filter { !it.oneShot && "forgejo-data" in it.networks }.map { it.id }.toSet() == setOf("forgejo","postgres"))
            val forgejo = spec.processes.single { it.id == "forgejo" && !it.oneShot }
            val image = inputs.inventory.images.single { it.product == "forgejo" }
            require(image.reference == "codeberg.org/forgejo/forgejo:17.0.1" && forgejo.image == image.pinnedImage && forgejo.imageId == image.imageId) {
                "Selected Forgejo version does not match the reviewed recovery census model"
            }
            val db = spec.processes.single { it.id == "postgres" && !it.oneShot }
            val launch = portableLaunch(host,bundle,entry,db.id)
            val native = PortableOwnerReadback(host)
            native.requireServing(spec,db,launch,pin.runtimeFingerprint)
            spec.store.verifyConfiguration(host)
            val result = PortableHostCommand(spec.store.prefix(host) + arguments(launch.containerId),
                mapOf("LANG" to "C", "LC_ALL" to "C")).run(12,8192)
            native.requireServing(spec,db,launch,pin.runtimeFingerprint)
            host.requireOwnerLocks(entry.episode.ownerPid,entry.episode.ownerStartTicks)
            return launch.containerId to result
        }
        private val json = PortableInstallContract.json
        private val ownerDir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        private fun <T> encode(serializer: kotlinx.serialization.KSerializer<T>, value: T) =
            PortableInstallContract.canonical(json.encodeToJsonElement(serializer,value))
        private fun encodeMap(value: Map<String,String>) = PortableInstallContract.canonical(buildJsonObject { value.forEach { (k,v) -> put(k,v) } })
        private fun token(value: ByteArray) = value.size in 20..4096 && value.all { it.toInt().toChar() in '!'..'~' }
        /** Verify capsule-authenticated bytes and preserve them in a distinct owner
         * target. Does not register, poll a restored job or authorize the live source. */
        @Serializable internal data class NonPollingReadback(val binding: PortableRunBinding, val episode: String,
            val bundleSha256: String, val postgresCid: String, val originalPostgresCid: String, val registration: QueueCensus,
            val captureSha256: String, val transportLeafSha256: String, val pollingEnabled: Boolean = false)

        /** Call at the recovered owner's before-Forgejo-START callback, with original
         * restored Postgres already running and no CI sidecar admitted. Validates real
         * restored DB rows and original transport bytes without an HTTP polling call. */
        fun verifyRecoveredNonPolling(host: PortableHostRuntime, inputs: PortableReleaseInputs,
            target: GenerationBundle, episode: String): NonPollingReadback {
            val context = host.context
            inputs.requireContext(context)
            val root = host.generationRoot
            val entry = PortableOwnerEpisodes.current(root)
            val stage = root.resolve("ci-cold-original")
            val snapshot = requireNotNull(target.recoverySourceKopia)
            val sourceRun = requireNotNull(target.request.recoveredForgejoCi?.portableRun)
            val bundleSha = ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("bundle.json"),4194304))
            require(!context.detachedFixture && entry.episode.episodeId == episode && entry.episode.ordinal == 1 && entry.episode.recovered &&
                entry.episode.bundleSha256 == bundleSha && entry.episode.ownerPid == ProcessHandle.current().pid() &&
                entry.episode.binding == context.binding && target.request.portable == context.binding &&
                sourceRun.siteId == context.policy.siteId && sourceRun.generation == snapshot.generation &&
                target.request.forgejoCi == null && target.request.recoveredForgejoCiTarget == null)
            host.requireOwnerLocks(entry.episode.ownerPid,entry.episode.ownerStartTicks)
            val pin = target.members.single()
            for (kind in listOf("launch","member")) require(Files.notExists(entry.effects(root).resolve(
                "quadlet-$kind-${pin.spec.name}-forgejo.intent.json"),NOFOLLOW_LINKS)) { "Restored Forgejo writers must not yet have started" }
            pin.spec.processes.single { it.id == "forgejo" && !it.oneShot }
            val stopped = pin.spec.store.readbackCommands(host).run(listOf("container","exists","p0v3-live-${pin.spec.name}-forgejo"))
            require(stopped.exitCode == 1 && stopped.output.isBlank())
            val captured = ReleasePrivateFiles.read(stage.resolve("manifest.json"),65536)
            val meta = PortableInstallContract.decodeCanonical<ColdCi>(captured)
            val receipt = ReleasePrivateFiles.read(stage.resolve("import.result.json"),8192)
            require(receipt.contentEquals(ReleasePrivateFiles.read(stage.resolve("import.intent.json"),8192)))
            val bound = json.parseToJsonElement(receipt.decodeToString(throwOnInvalidSequence=true)).jsonObject
            require(bound.getValue("capture").jsonPrimitive.content == snapshot.id &&
                bound.getValue("sourceStateSha256").jsonPrimitive.content == ReleaseLocks.sha256(captured) &&
                bound.getValue("sourceBundleSha256").jsonPrimitive.content == snapshot.bundleSha256 &&
                bound.getValue("target") == json.encodeToJsonElement(PortableRunBinding.serializer(),context.binding) &&
                meta.run == context.copy(generation=snapshot.generation).binding && meta.bundleSha256 == snapshot.bundleSha256 &&
                meta.repository == inputs.ci.repository && meta.commit == inputs.ci.trustedCommit)
            fun original(name: String): Path = stage.resolve(name).also { path ->
                val raw = ReleasePrivateFiles.read(path,65536)
                try { require(ReleaseLocks.sha256(raw) == meta.files.getValue(name)) } finally { raw.fill(0) }
            }
            require(meta.files.keys == RECOVERY_NAMES - "manifest.json")
            meta.files.keys.forEach { original(it) }
            val registration = original("registration.json")
            val p = target.request.recoveredForgejoCi!!
            val python = host.tool("python3").path
            val registered = PortableHostCommand(listOf(python,"-I","-c",REGISTRATION,registration.toString(),host.ownerUid.toString(),
                sourceRun.unitPrefix,"https://${sourceRun.forgejoHost}/","p0v3-rootless-oci:docker://${p.enrollment.jobImage}"),
                mapOf("LANG" to "C")).run(10,4096)
            require(registered.exitCode == 0 && json.decodeFromString<Registration>(registered.output.trim()) ==
                Registration(meta.runnerId,meta.runnerUuid,meta.files.getValue("registration.json")))
            val ca = original("transport-ca.pem"); val leaf = original("transport-leaf.pem"); val key = original("transport-leaf-key.pem")
            fun openssl(vararg args: String): String {
                val command = PortableHostCommand(listOf(host.tool("openssl").path) + args, mapOf("LANG" to "C")).run(10,8192)
                require(command.exitCode == 0) { "Original CI transport identity could not be verified" }
                return command.output.trim()
            }
            openssl("verify","-CAfile",ca.toString(),"-no-CApath","-no-CAstore","-purpose","sslserver",
                "-verify_hostname",sourceRun.forgejoHost,leaf.toString())
            require(openssl("x509","-in",leaf.toString(),"-pubkey","-noout") == openssl("pkey","-in",key.toString(),"-pubout"))
            requireRecoveredAccountAbsent(host)
            val (cid,rows) = observeQueue(host,inputs,target,entry,meta.repository,meta.runnerId,meta.runnerUuid)
            require(cid != meta.queue.postgresCid && rows == meta.queue.database)
            val result = NonPollingReadback(context.binding,episode,bundleSha,cid,meta.queue.postgresCid,rows,
                ReleaseLocks.sha256(captured),meta.files.getValue("transport-leaf.pem"))
            ReleasePrivateFiles.save(stage.resolve("nonpolling.result.json"),encode(NonPollingReadback.serializer(),result))
            return result
        }

        /** Reads the original one-use recovered receipt and verifies continued absence
         * of the target polling account/units. Valid during READY and before/after STOP. */
        fun requireRecoveredNonPolling(host: PortableHostRuntime, inputs: PortableReleaseInputs,
            target: GenerationBundle, episode: String): NonPollingReadback {
            val context = host.context
            inputs.requireContext(context)
            val root = host.generationRoot
            val entry = PortableOwnerEpisodes.current(root)
            val stage = root.resolve("ci-cold-original")
            val snapshot = requireNotNull(target.recoverySourceKopia)
            val bundleSha = ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("bundle.json"),4194304))
            require(!context.detachedFixture && entry.episode.episodeId == episode && entry.episode.ordinal == 1 && entry.episode.recovered &&
                entry.episode.bundleSha256 == bundleSha && entry.episode.ownerPid == ProcessHandle.current().pid() &&
                entry.episode.binding == context.binding && target.request.portable == context.binding &&
                target.request.forgejoCi == null && target.request.recoveredForgejoCiTarget == null)
            host.requireOwnerLocks(entry.episode.ownerPid,entry.episode.ownerStartTicks)
            val result = PortableInstallContract.decodeCanonical<NonPollingReadback>(ReleasePrivateFiles.read(stage.resolve("nonpolling.result.json"),8192))
            val manifest = ReleasePrivateFiles.read(stage.resolve("manifest.json"),65536)
            val meta = PortableInstallContract.decodeCanonical<ColdCi>(manifest)
            require(result.binding == context.binding && result.episode == episode && result.bundleSha256 == bundleSha && !result.pollingEnabled &&
                result.captureSha256 == ReleaseLocks.sha256(manifest) && meta.run == context.copy(generation=snapshot.generation).binding &&
                meta.bundleSha256 == snapshot.bundleSha256 && meta.repository == inputs.ci.repository && meta.commit == inputs.ci.trustedCommit &&
                result.registration == meta.queue.database && result.originalPostgresCid == meta.queue.postgresCid &&
                result.postgresCid != result.originalPostgresCid &&
                result.postgresCid == portableLaunch(host,target,entry,"postgres").containerId &&
                meta.files.keys == RECOVERY_NAMES - "manifest.json" && result.transportLeafSha256 == meta.files.getValue("transport-leaf.pem"))
            for ((name,sha) in meta.files) {
                val raw = ReleasePrivateFiles.read(stage.resolve(name),65536)
                try { require(ReleaseLocks.sha256(raw) == sha) } finally { raw.fill(0) }
            }
            requireRecoveredAccountAbsent(host)
            host.requireOwnerLocks(entry.episode.ownerPid,entry.episode.ownerStartTicks)
            return result
        }

        private fun requireRecoveredAccountAbsent(host: PortableHostRuntime) {
            val context = host.context
            val account = host.ciAccount()
            val prefix = "p0v3-${context.policy.siteId}-ci-${context.generation}"
            val scope = Path.of(account.home).resolve(".local/share/p0v3-ci/${context.policy.siteId}/${context.generation}")
            val sudo = host.tool("sudo").path
            val python = host.tool("python3").path
            val cmd = listOf(sudo,"-n","-u",account.name,"--",python,"-I","-c",EXEC,account.home,account.runtimeDir)
            val env = mapOf("LANG" to "C")
            val disk = PortableHostCommand(cmd + listOf(python,"-I","-c",COLD_ACCOUNT_ABSENCE,account.home,scope.toString(),prefix),env)
                .run(10,4096)
            require(disk.exitCode == 0 && disk.output.isBlank()) { "Recovered account scope or unit files unexpectedly exist" }
            val systemd = PortableHostCommand(cmd + listOf(host.tool("systemctl").path,"--user","list-units","--all","--plain",
                "--no-legend","--no-pager","$prefix-*"),env).run(10,4096)
            require(systemd.exitCode == 0 && systemd.output.isBlank()) { "Recovered CI unit unexpectedly loaded" }
            val podman = listOf(host.tool("podman").path,"--remote=false")
            for (args in listOf(listOf("ps","--all","--filter","name=^$prefix-","--format","{{.ID}}"),
                    listOf("network","ls","--filter","name=^$prefix-","--format","{{.ID}}"))) {
                val census = PortableHostCommand(cmd + podman + args,env).run(15,4096)
                require(census.exitCode == 0 && census.output.isBlank()) { "Recovered CI container or network unexpectedly exists" }
            }
        }

        fun stageRecovered(host: PortableHostRuntime, inputs: PortableReleaseInputs, source: GenerationBundle,
            target: GenerationBundle, manifest: CapsuleManifest, payloadRoot: Path): ActivationInput {
            val context = host.context
            require(!context.detachedFixture)
            host.requireOwner(); inputs.requireContext(context)
            val old = requireNotNull(source.request.portable)
            val selected = requireNotNull(source.request.forgejoCi)
            require(old.siteId == context.policy.siteId && old.generation != context.generation &&
                old == context.copy(generation=old.generation).binding && target.request.portable == context.binding &&
                target.request.forgejoCi == null && target.request.recoveredForgejoCi == selected &&
                target.request.recoveredForgejoCiTarget == null && target.recoverySourceKopia != null &&
                manifest.generation == old.generation && manifest.controllerFiles.containsAll(RECOVERY_FILES) &&
                Files.isDirectory(payloadRoot,NOFOLLOW_LINKS) && payloadRoot.toRealPath() == payloadRoot)
            val pins = manifest.files.filter { it.name.startsWith("$RECOVERY_PREFIX/") }
            require(pins.size == RECOVERY_FILES.size && pins.map { it.name }.toSet() == RECOVERY_FILES)
            fun original(name: String): ByteArray {
                val file = pins.single { it.name == "$RECOVERY_PREFIX/$name" }
                val bytes = ReleasePrivateFiles.read(payloadRoot.resolve(file.name),65536)
                if (bytes.size.toLong() != file.bytes || ReleaseLocks.sha256(bytes) != file.sha256) {
                    bytes.fill(0); error("Changed authenticated portable CI capture bytes")
                }
                return bytes
            }
            val receipt = original("manifest.json")
            val metadata = PortableInstallContract.decodeCanonical<ColdCi>(receipt)
            require(metadata.run == old && metadata.bundleSha256 == manifest.bundleSha256 &&
                metadata.repository == inputs.ci.repository && metadata.commit == inputs.ci.trustedCommit &&
                metadata.files.keys == RECOVERY_NAMES - "manifest.json" && metadata.runnerId > 0 &&
                metadata.runnerUuid.matches(Regex("[a-f0-9-]{32,36}")) && metadata.episode.matches(Regex("e-[a-f0-9]{12}")) &&
                metadata.queue.binding == old && metadata.queue.bundleSha256 == manifest.bundleSha256 && metadata.queue.episode == metadata.episode &&
                metadata.queue.runnerStopSha256 == metadata.stoppedSha256 && metadata.queue.database.runnerId == metadata.runnerId &&
                metadata.queue.database.runnerUuid == metadata.runnerUuid && metadata.queue.database.repositoryId > 0 &&
                metadata.queue.postgresCid != metadata.queue.forgejoCid && listOf(metadata.stoppedSha256,metadata.accountFilesSha256,
                    metadata.queue.postgresCid,metadata.queue.forgejoCid,metadata.queue.forgejoStopSha256).all(PortableInstallContract.digest::matches))
            val stage = host.generationRoot.resolve("ci-cold-original")
            ReleasePrivateFiles.directory(stage.parent)
            Files.createDirectory(stage,ownerDir); ReleasePrivateFiles.sync(stage.parent)
            val intent = PortableInstallContract.canonical(buildJsonObject {
                put("sourceBundleSha256",manifest.bundleSha256); put("capture",manifest.id)
                put("sourceStateSha256",ReleaseLocks.sha256(receipt))
                put("target",json.encodeToJsonElement(PortableRunBinding.serializer(),context.binding))
            })
            ReleasePrivateFiles.save(stage.resolve("import.intent.json"),intent)
            for (name in metadata.files.keys.sorted()) {
                val bytes = original(name)
                try { require(ReleaseLocks.sha256(bytes) == metadata.files.getValue(name)); ReleasePrivateFiles.save(stage.resolve(name),bytes) }
                finally { bytes.fill(0) }
            }
            ReleasePrivateFiles.save(stage.resolve("manifest.json"),receipt)
            val result = stage.resolve("import.result.json")
            ReleasePrivateFiles.save(result,intent)
            return ActivationInput(result.toString(),ReleaseLocks.sha256(intent))
        }

        fun open(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle): PortableForgejoCi {
            val context = host.context
            require(!context.detachedFixture && bundle.recoverySourceKopia == null)
            host.requireOwner(); PortablePrivateRoutes.requireContext(bundle,context)
            val bytes = ReleasePrivateFiles.read(host.generationRoot.resolve("bundle.json"),4194304)
            require(json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true)) == bundle)
            SiteOwnerships.checkSealed(bundle)
            val plan = requireNotNull(bundle.request.forgejoCi)
            ForgejoCiSourcePlan.requirePreparedPortable(context,release,plan)
            val account = host.ciAccount()
            require(plan.portableRun?.dedicatedHome == account.home && plan.dedicatedAccount == account.name &&
                plan.dedicatedUid.toLong() == account.uid && plan.dedicatedGid.toLong() == account.gid)
            val passwd = rootText("/etc/passwd").lines().filter { it.isNotBlank() }.map { it.split(':') }
            val row = passwd.single { it.size == 7 && it[0] == account.name }
            require(row[2].toLong() == account.uid && row[3].toLong() == account.gid && row[5] == account.home &&
                passwd.count { it.size == 7 && it[2].toLongOrNull() == account.uid } == 1)
            subUid(account)
            return PortableForgejoCi(host,release,bundle,account,ReleaseLocks.sha256(bytes))
        }
        private fun rootText(text: String): String {
            val path = Path.of(text)
            PortableHostRuntime.requireRootAncestors(path.parent)
            val attrs = Files.readAttributes(path,"unix:uid,nlink,mode",NOFOLLOW_LINKS)
            require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath() == path &&
                (attrs.getValue("uid") as Number).toLong() == 0L && (attrs.getValue("nlink") as Number).toInt() == 1 &&
                (attrs.getValue("mode") as Number).toInt() and 0xE12 == 0)
            return Files.newInputStream(path,NOFOLLOW_LINKS).use { it.readNBytes(1048577) }.also { require(it.size in 1..1048576) }.decodeToString(throwOnInvalidSequence = true)
        }
        private fun subUid(account: PortableCiAccountDescriptor): Pair<Long,Long> {
            val ranges = rootText("/etc/subuid").lines().filter { it.isNotBlank() }.map { line ->
                val parts = line.split(':')
                require(parts.size == 3)
                val start = parts[1].toLong(); val count = parts[2].toLong()
                require(start >= 65536 && count in 1..4294967295L && Math.addExact(start,count) <= 4294967296L)
                parts[0] to (start to start+count)
            }
            val selected = ranges.single { it.first == account.name || it.first == account.uid.toString() }
            require(selected.second.second - selected.second.first >= 65536 && ranges.none {
                it != selected && it.second.first < selected.second.second && selected.second.first < it.second.second })
            return selected.second
        }
        private const val EXEC = """import os,sys
home,run=sys.argv[1:3]
argv=sys.argv[3:]
os.execve(argv[0],argv,{'HOME':home,'LANG':'C','XDG_RUNTIME_DIR':run,'DBUS_SESSION_BUS_ADDRESS':'unix:path='+run+'/bus','PATH':'/usr/bin:/bin'})"""
        private const val STAGE = """import os,sys,json,base64,re,stat
from pathlib import Path
home,scope,uid,prefix=sys.argv[1:]; uid=int(uid); home=Path(home); scope=Path(scope)
assert home.is_absolute() and home==home.resolve() and home.lstat().st_uid==uid and home.lstat().st_mode&0o077==0
assert scope.is_relative_to(home) and scope!=home and os.getuid()==uid
os.umask(0o077)
def directory(path):
 if not os.path.lexists(path): path.mkdir(mode=0o700)
 st=path.lstat(); assert stat.S_ISDIR(st.st_mode) and st.st_uid==uid and st.st_mode&0o077==0 and path==path.resolve()
def create(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
 parent=os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
 try: os.fsync(parent)
 finally: os.close(parent)
assert not os.path.lexists(scope)
for p in list(scope.parents)[::-1]:
 if p.is_relative_to(home): directory(p)
scope.mkdir(mode=0o700); directory(scope/'guard-state'); directory(scope/'registration-stage')
for p in [home/'.config', home/'.config/systemd',home/'.config/systemd/user',home/'.config/containers',home/'.config/containers/systemd']: directory(p)
files=json.load(sys.stdin); assert 8<=len(files)<=20
for key,body in sorted(files.items()):
 kind,name=key.split('/'); assert re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}',name)
 raw=base64.b64decode(body,validate=True); assert 1<=len(raw)<=131072
 if kind=='units':
  assert name.startswith(prefix+'-') and name.endswith(('.service','.container','.network'))
  path=home/('.config/systemd/user' if name.endswith('.service') else '.config/containers/systemd')/name
 else: assert kind=='files'; path=scope/name
 create(path,raw)
"""
        private const val HASH_STAGE = """import os,stat,hashlib,sys
from pathlib import Path
home,scope=sys.argv[1:3]; home=Path(home); scope=Path(scope)
for record in sys.argv[3:]:
 kind,name=record.split('/'); assert '/' not in name
 if kind=='units': p=home/('.config/systemd/user' if name.endswith('.service') else '.config/containers/systemd')/name
 else: assert kind=='files'; p=scope/name
 assert p==p.resolve(); fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb') as f:
  st=os.fstat(f.fileno()); assert stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and st.st_mode&0o077==0
  raw=f.read(131073); assert len(raw)==st.st_size and 1<=len(raw)<=131072
  print(hashlib.sha256(raw).hexdigest())
"""
        private const val COLD_ACCOUNT_ABSENCE = """import os,sys
from pathlib import Path
home=Path(sys.argv[1]); scope=Path(sys.argv[2]); prefix=sys.argv[3]
assert home==home.resolve() and scope==scope.resolve() and scope.is_relative_to(home)
assert not os.path.lexists(scope)
units=home/'.config/systemd/user'
if units.exists():
 assert units==units.resolve() and units.is_dir()
 assert not any(p.name.startswith(prefix+'-') or p.name==prefix+'.service' for p in units.iterdir())
"""
        private const val COLD_EXPORT = """import os,sys,stat,json,base64
from pathlib import Path
root=Path(sys.argv[1]); assert root==root.resolve() and root.lstat().st_uid==os.getuid()
def read(p,limit):
 assert p==p.resolve(); fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb') as f:
  s=os.fstat(f.fileno()); assert s.st_uid==os.getuid() and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_mode&0o077==0
  raw=f.read(limit+1); assert len(raw)==s.st_size and 1<=len(raw)<=limit; return raw
files={name:read(root/name,16384) for name in ['transport-ca.pem','transport-leaf.pem','transport-leaf-key.pem']}
files['registration.json']=read(root/'.runner',16384)
state=root/'guard-state'; names=sorted(state.iterdir()); assert len(names)<=128
records={p.name:base64.b64encode(read(p,8192)).decode() for p in names}; assert sum(len(v) for v in records.values())<=48000
files['guard-records.json']=json.dumps(records,separators=(',',':'),sort_keys=True).encode()
print(json.dumps({k:base64.b64encode(v).decode() for k,v in files.items()},separators=(',',':'),sort_keys=True))
"""
        private const val GUARD_TERMINAL = """import os,sys,stat
from pathlib import Path
root=Path(sys.argv[1]); assert root==root.resolve() and root.lstat().st_uid==os.getuid()
names={p.name for p in root.iterdir()}; assert len(names)<=1024
assert all(name[:-12]+'.result.json' in names for name in names if name.endswith('.intent.json'))
assert 'create.result.json' not in names or ('wait.result.json' in names or 'stop.result.json' in names)
"""
        private const val ADOPT_REGISTRATION = """import os,stat,sys
src,dst=sys.argv[1:]; fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,'rb') as f:
 s=os.fstat(f.fileno()); assert s.st_uid==os.getuid() and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_mode&0o777==0o600
 data=f.read(16385); assert len(data)==s.st_size and 1<=len(data)<=16384
fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600)
with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
from pathlib import Path
fd=os.open(Path(dst).parent,os.O_DIRECTORY|os.O_NOFOLLOW)
try: os.fsync(fd)
finally: os.close(fd)
"""
        private const val REGISTRATION = """import os,stat,hashlib,sys,json
p,uid,name,address,label=sys.argv[1:]; fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,'rb') as f:
 st=os.fstat(f.fileno()); assert stat.S_ISREG(st.st_mode) and st.st_uid==int(uid) and st.st_mode&0o777==0o600 and st.st_nlink==1 and 1<=st.st_size<=16384
 raw=f.read(16385); assert len(raw)==st.st_size
j=json.loads(raw); assert j['name']==name and j['address']==address and j['labels']==[label] and isinstance(j['token'],str) and j['token']
print(json.dumps({'id':j['id'],'uuid':j['uuid'],'fileSha256':hashlib.sha256(raw).hexdigest()}))"""
        private const val SOCKET = """import os,stat,sys
p,uid=sys.argv[1:]; st=os.lstat(p); assert stat.S_ISSOCK(st.st_mode) and st.st_uid==int(uid) and st.st_mode&0o777==0o600
print(st.st_ino)"""
        private const val ABSENT = """import os,sys
assert not os.path.lexists(sys.argv[1])"""
    }
}
