<?php
/** Generated SSO stacks only. Based on the r5 Firefly III 6.7.9 AuthServiceProvider.
 * Copyright (c) 2019 james@firefly-iii.org. SPDX-License-Identifier: AGPL-3.0-or-later
 */
declare(strict_types=1);
namespace FireflyIII\Providers;

use Closure;
use FireflyIII\Support\Authentication\RemoteUserGuard;
use FireflyIII\User;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Foundation\Support\Providers\AuthServiceProvider as ServiceProvider;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Laravel\Passport\Http\Controllers\AuthorizationController;
use Laravel\Passport\Passport;

final class AuthServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        umask(0077);
        Passport::tokensExpireIn(now()->addMinutes(15));
        Passport::personalAccessTokensExpireIn(now()->addMinutes(15));
        Passport::refreshTokensExpireIn(now()->addMinutes(15));
        require_once '/opt/firefly/ApiSubjectBoundary.php';
        $this->app->booted(function (): void {
            $this->app['router']->pushMiddlewareToGroup('api', \P0\Finance\ApiSubjectBoundary::class);
            $this->app['router']->pushMiddlewareToGroup('web', PassportConsentSubject::class);
            // Only Passport's interactive controller requires StatefulGuard. Leave the default
            // remote guard, API bearer validation and all native Passport controllers in place.
            $this->app->when(AuthorizationController::class)->needs(StatefulGuard::class)->give(
                static fn () => new PassportConsentReader(PassportConsentSubject::member(request()))
            );
        });
    }
}

final class PassportConsentSubject
{
    private const SLOT = 'p0_passport_pending_member';

    public static function member(Request $r): User
    {
        abort_unless($r->is('oauth/authorize') && config('passport.guard') === 'remote_user_guard', 403);
        $sub = $r->server('HTTP_X_FORWARDED_USER');
        abort_unless(is_string($sub) && preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/D', $sub), 403);
        $guard = Auth::guard('remote_user_guard');
        abort_unless($guard instanceof RemoteUserGuard, 403);
        $user = $guard->user();
        // On this stack the native provider uses the validated sub, not a mutable email claim.
        abort_unless($user instanceof User && !$user->blocked && $user->email === $sub, 403);
        return $user;
    }

    public function handle(Request $r, Closure $next)
    {
        if (!$r->is('oauth/authorize')) return $next($r);
        $member = self::member($r);
        $key = [$member->email, (string) $member->getAuthIdentifier()];
        $session = $r->session();
        if ($r->isMethod('GET')) {
            $session->forget([self::SLOT, 'authToken', 'authRequest']);
            $response = $next($r);
            if ($response->getStatusCode() === 200 && $session->has(['authToken','authRequest'])) {
                $session->put(self::SLOT, $key);
            }
            return $response;
        }
        if (!in_array($r->method(), ['POST','DELETE'], true) || $session->pull(self::SLOT) !== $key) {
            $session->forget(['authToken','authRequest']);
            abort(403);
        }
        return $next($r); // Native CSRF, one-use consent token, decision, PKCE and redirect checks.
    }
}

/** A read-only view of the member authenticated on this request. It cannot issue a session. */
final class PassportConsentReader implements StatefulGuard
{
    public function __construct(private readonly User $member) {}
    public function user() { return $this->member; }
    public function id() { return $this->member->getAuthIdentifier(); }
    public function hasUser() { return true; }
    public function check() { return true; }
    public function guest() { return false; }
    public function viaRemember() { return false; }
    public function validate(array $credentials = []) { return false; }
    public function attempt(array $credentials = [], $remember = false) { return false; }
    public function once(array $credentials = []) { return false; }
    public function loginUsingId($id, $remember = false) { return false; }
    public function onceUsingId($id) { return false; }
    public function login(Authenticatable $user, $remember = false) { abort(403); }
    public function setUser(Authenticatable $user) { abort(403); }
    public function logout() { abort(403); } // Reauthentication belongs to the issuer.
}
