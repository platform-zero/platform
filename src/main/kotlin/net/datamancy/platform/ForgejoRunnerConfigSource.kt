package net.datamancy.platform

/** Runner configuration for one repository-scoped EPHEMERAL native job. The
 * source alone neither registers a runner nor authorizes a job create: the
 * rootless socket guard and effective native-image readback are still required.
 */
internal object ForgejoRunnerConfigSource {
    fun config(enrollment: TrustedForgejoWorkflowEnrollment, review: ForgejoWorkflowReview,
        registrationPath: String): String {
        require(registrationPath.matches(Regex("/home/webservices-lab-ci-runner/\\.local/share/p0v3-ci/q-[a-f0-9]{12}/\\.runner")))
        val generation = registrationPath.substringAfter("p0v3-ci/").substringBefore('/')
        return render(enrollment, review, registrationPath, "p0v3-ci-$generation-internal",
            "/home/webservices-lab-ci-runner/.local/share/p0v3-ci/$generation/transport-ca.pem")
    }

    fun configPortable(plan: ForgejoCiSourcePlan, review: ForgejoWorkflowReview, context: PortableInstallContext): String {
        val run = requireNotNull(plan.portableRun)
        require(run == PortableForgejoCiRun.from(context)) { "Foreign portable runner config scope" }
        plan.validate(context.generation)
        return render(plan.enrollment, review, "${run.accountRoot}/.runner", "${run.unitPrefix}-internal",
            "${run.accountRoot}/transport-ca.pem")
    }

    private fun render(enrollment: TrustedForgejoWorkflowEnrollment, review: ForgejoWorkflowReview,
        registrationPath: String, network: String, caPath: String): String {
        require(review == ForgejoRunnerWorkflowPreview.review(enrollment, ForgejoWorkflowJobShape(
            enrollment.repository, enrollment.workflowSha256, enrollment.trustedCommit,
            "p0v3-rootless-oci", enrollment.jobImage, jobsContainerOverride = enrollment.jobImage)) &&
            enrollment.jobImageId.matches(Regex("[a-f0-9]{64}")))
        val memoryBytes = Math.multiplyExact(enrollment.memoryMiB.toLong(), 1048576L)
        return """
            log:
              level: warn
              job_level: info
            runner:
              file: $registrationPath
              capacity: 1
              timeout: 30m
              labels:
                - p0v3-rootless-oci:docker://${enrollment.jobImage}
            cache:
              enabled: false
            container:
              network: "$network"
              privileged: false
              valid_volumes:
                - $caPath
              docker_host: "-"
              options: "--memory=${memoryBytes} --memory-swap=${memoryBytes} --cpus=2 --pids-limit=256 --user=1000:1000 --cap-drop=ALL --security-opt=no-new-privileges --volume=$caPath:/etc/ssl/certs/p0v3-ci-forgejo-ca.pem:ro --env=SSL_CERT_FILE=/etc/ssl/certs/p0v3-ci-forgejo-ca.pem --env=GIT_SSL_CAINFO=/etc/ssl/certs/p0v3-ci-forgejo-ca.pem --env=NODE_EXTRA_CA_CERTS=/etc/ssl/certs/p0v3-ci-forgejo-ca.pem --env=CURL_CA_BUNDLE=/etc/ssl/certs/p0v3-ci-forgejo-ca.pem"
        """.trimIndent() + "\n"
    }
}
