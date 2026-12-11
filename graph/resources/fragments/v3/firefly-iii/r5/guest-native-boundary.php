<?php
/** Native importer session ownership. Passport alone authenticates the member;
 * allow only its built-in state/PKCE flow before a native identity is known. */
declare(strict_types=1);
namespace P0\Finance;

use App\Services\Session\Constants;
use App\Services\Shared\Authentication\SecretManager;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class SubjectBoundary
{
    private const ORIGIN = 'https://firefly.p0.home.arpa';
    private const SLOT = 'p0_native_finance_id';

    private static function clear(Request $r): void
    {
        $r->session()->invalidate();
        $r->session()->regenerateToken();
        abort(403, 'Finance session ended. Start a new authorization.');
    }

    private static function id(Request $r, string $token): string
    {
        // Query the site's own Passport guard over verified TLS. Do not infer
        // identity from bearer contents, login/email, cookies or proxy headers.
        if (strlen($token) > 65536 || !preg_match('/^[a-zA-Z0-9_.~-]+$/D', $token)) self::clear($r);
        $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true,
            'cafile' => '/run/secrets/finance-ingress-ca.pem'], 'http' => ['timeout' => 10,
            'follow_location' => 0, 'header' => "Accept: application/json\r\nAuthorization: Bearer ".$token."\r\n"]]);
        $body = @file_get_contents(self::ORIGIN.'/api/v1/about/user', false, $ctx, 0, 65537);
        if ($body === false || strlen($body) > 65536 || !preg_match('~^HTTP/\S+ 200(?: |$)~', $http_response_header[0] ?? '')) self::clear($r);
        $user = json_decode($body, true, 32);
        $id = $user['data']['id'] ?? null;
        if (!is_string($id) && !is_int($id)) self::clear($r);
        if (!preg_match('/^[1-9][0-9]{0,18}$/D', (string)$id)) self::clear($r);
        return (string)$id;
    }

    public function handle(Request $request, Closure $next): Response
    {
        ImporterSubjects::assertPolicy();
        $path = $request->getPathInfo();
        abort_unless(ManualFilePolicy::permits($path, $request->method()), 403);
        if ($path === '/health') return $next($request);
        abort_unless(config('importer.url') === self::ORIGIN, 503);
        $session = $request->session();
        $bound = $session->get(self::SLOT);
        $token = SecretManager::getAccessToken();
        if ($token === '') {
            if ($bound !== null) self::clear($request);
            if ($path === '/' && $request->isMethod('GET')) return redirect(route('token.index'));
            abort_unless($request->isMethod('GET') && in_array($path, ['/token','/callback'], true), 401);
            abort_unless(SecretManager::getBaseUrl() === self::ORIGIN && SecretManager::getVanityUrl() === self::ORIGIN &&
                SecretManager::getClientId() === config('importer.client_id'), 403);
            if ($path === '/callback') {
                abort_unless($session->get('form_base_url') === self::ORIGIN && $session->get('form_vanity_url') === self::ORIGIN &&
                    $session->get('form_client_id') === config('importer.client_id'), 403);
            }
            $response = $next($request); // Native state, verifier, redirect and code exchange.
            $after = SecretManager::getAccessToken();
            if ($after !== '') {
                if ($path !== '/callback') self::clear($request);
                $id = self::id($request, $after);
                $session->regenerate(true);
                $session->put(self::SLOT, $id);
            }
            $session->forget(Constants::SESSION_REFRESH_TOKEN);
            return $response;
        }
        if (!is_string($bound) || $bound !== self::id($request, $token) || $path === '/callback') self::clear($request);
        $request->attributes->set(self::SLOT, $bound);
        ImporterSubjects::configureSubjectStorage();
        return $next($request);
    }
}
