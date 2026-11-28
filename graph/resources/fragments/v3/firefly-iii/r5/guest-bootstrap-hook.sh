#!/bin/sh
# ServerSideUp sources this hook in a POSIX sh subshell for the pinned image.
# No composer, package download, startup build, live source rewrite or key generation.
set -eu
umask 077
test "${APP_ENV:-}" = production && test "${APP_DEBUG:-}" = false || exit 1
test "${FIREFLY_III_PATH:-}" = /var/www/html && test "${AUTORUN_ENABLED:-}" = false || exit 1
test "${LOG_LEVEL:-warning}" != debug && test "${LOG_OUTPUT_LEVEL:-warning}" != debug || exit 1
cd /var/www/html
/bin/bash -e /usr/local/bin/finalize-image.sh
mkdir -p storage/import-jobs storage/configurations
# Native supported runtime configuration caching, NOT dependency/image builds.
php artisan config:clear --no-ansi >/dev/null
php artisan config:cache --no-ansi >/dev/null
php artisan importer:version --no-ansi
php /opt/firefly-importer/initialize-policy.php
