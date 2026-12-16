<?php
// Offline control: use PHP CLI with pcntl and a private scratch directory.
// The repository methods in the rendered release use Laravel; these stubs model
// only the native job encoding and the version/identifier API used for a save.
declare(strict_types=1);

namespace App\Exceptions {
    final class ImporterErrorException extends \RuntimeException {}
}
namespace Ramsey\Uuid {
    final class Uuid {
        public static function isValid(string $id): bool { return $id === \App\Models\ImportJob::ID; }
    }
}
namespace App\Models {
    final class ImportJob {
        public const ID = '11a2a267-e4ae-4b42-9583-60314e57fc48';
        public string $identifier = self::ID;
        public function __construct(private int $counter) {}
        public function getInstanceCounter(): int { return $this->counter; }
        public function toString(): string {
            return json_encode(['identifier'=>self::ID, 'instance_counter'=>$this->counter,
                'note'=>str_repeat('x', 256 * 1024)], JSON_THROW_ON_ERROR);
        }
    }
}
namespace {
    use App\Exceptions\ImporterErrorException;
    use App\Models\ImportJob;
    use P0\Finance\GuestJobFile;

    require __DIR__.'/../../graph/resources/fragments/v3/firefly-iii/r5/guest-job-file.php';
    function check(bool $ok): void {
        if (!$ok) throw new RuntimeException('Importer publication control failed.');
    }
    function refuse(string $path, ImportJob $job): void {
        try { GuestJobFile::save($path, $job); }
        catch (ImporterErrorException|JsonException $e) { return; }
        throw new RuntimeException('Inconsistent job was accepted.');
    }
    umask(0077);
    check(PHP_SAPI === 'cli' && function_exists('pcntl_fork'));
    $dir = getcwd().'/.job-test-'.bin2hex(random_bytes(12));
    check(mkdir($dir, 0700));
    $path = $dir.'/'.ImportJob::ID.'.json';
    $first = new ImportJob(1);
    GuestJobFile::save($path, $first);
    $old = fopen($path, 'rb');
    GuestJobFile::save($path, new ImportJob(2));
    check(stream_get_contents($old) === $first->toString());
    fclose($old);
    check(file_get_contents($path) === (new ImportJob(2))->toString());
    $pid = pcntl_fork();
    check($pid >= 0);
    if ($pid === 0) {
        for ($i=3; $i<=82; ++$i) GuestJobFile::save($path, new ImportJob($i));
        exit(0);
    }
    $reads = 0;
    $previous = 2;
    do {
        $bytes = file_get_contents($path);
        $n = json_decode($bytes, true, 8, JSON_THROW_ON_ERROR)['instance_counter'];
        check($previous <= $n && $n <= 82 && $bytes === (new ImportJob($n))->toString());
        $previous = $n;
        ++$reads;
        $done = pcntl_waitpid($pid, $status, WNOHANG);
        check($done >= 0);
    } while (!$done);
    check(pcntl_wifexited($status) && pcntl_wexitstatus($status) === 0);
    $expected = (new ImportJob(82))->toString();
    refuse($path, $first);
    check(file_get_contents($path) === $expected && (fileperms($path)&0777) === 0600);
    check(link($path, $dir.'/linked'));
    refuse($path, new ImportJob(83));
    check(unlink($dir.'/linked') && rename($path, $dir.'/saved'));
    check(symlink($dir.'/saved', $path));
    refuse($path, new ImportJob(83));
    check(is_link($path) && file_get_contents($dir.'/saved') === $expected);
    check(unlink($path) && unlink($dir.'/saved'));
    foreach (['', '{', '{"identifier":"other","instance_counter":1}'] as $bad) {
        check(file_put_contents($path, $bad) === strlen($bad));
        refuse($path, new ImportJob(83));
        check(file_get_contents($path) === $bad);
    }
    check(unlink($path) && rmdir($dir));
    echo "PASS importer job publication: old descriptor, 80 writes, $reads complete polls, stale/linked/corrupt refusals\n";
}
