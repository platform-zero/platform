<?php
namespace P0\Finance;

use App\Exceptions\ImporterErrorException;
use App\Models\ImportJob;
use Ramsey\Uuid\Uuid;

/** The local import-jobs disk is created by guest-bootstrap-hook.sh. Flysystem's
 * readers don't take the writer's LOCK_EX, so an in-place put can expose empty
 * or partial JSON to concurrent status polls. Keep the native job format. */
final class GuestJobFile
{
    public static function save(string $path, ImportJob $job): void
    {
        if (!Uuid::isValid($job->identifier) || basename($path) !== $job->identifier.'.json') {
            throw new ImporterErrorException('Invalid import job path.');
        }
        $directory = dirname($path);
        $bytes = $job->toString();
        $dir = fopen($directory, 'r');
        if ($dir === false) {
            throw new ImporterErrorException('Missing import job directory.');
        }
        try {
            // Serialize the native stale-instance check with publication. Readers
            // need no lock and continue to see the previous complete version.
            if (!flock($dir, LOCK_EX)) {
                throw new ImporterErrorException('Cannot lock import job directory.');
            }
            clearstatcache(true, $path);
            if (is_link($path)) {
                throw new ImporterErrorException('Unsafe import job path.');
            }
            if (file_exists($path)) {
                if (!is_file($path) || stat($path)['nlink'] !== 1) {
                    throw new ImporterErrorException('Unsafe import job file.');
                }
                $old = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
                if (($old['identifier'] ?? null) !== $job->identifier || !is_int($old['instance_counter'] ?? null)
                    || $old['instance_counter'] > $job->getInstanceCounter()) {
                    throw new ImporterErrorException('Stale or inconsistent import job.');
                }
            }
            $temp = $directory.'/.job-'.bin2hex(random_bytes(16));
            $out = fopen($temp, 'xb');
            if ($out === false) {
                throw new ImporterErrorException('Cannot stage import job.');
            }
            $published = false;
            try {
                if (!chmod($temp, 0600) || fwrite($out, $bytes) !== strlen($bytes) || !fflush($out) || !fsync($out)
                    || !rename($temp, $path)) {
                    throw new ImporterErrorException('Cannot publish import job.');
                }
                $published = true;
                if (!fsync($dir)) {
                    throw new ImporterErrorException('Import job durability uncertain.');
                }
            } finally {
                fclose($out);
                if (!$published) {
                    unlink($temp);
                }
            }
        } finally {
            fclose($dir);
        }
    }
}
