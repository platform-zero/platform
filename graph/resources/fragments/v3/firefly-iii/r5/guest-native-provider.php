<?php
/** Native Firefly 6.7.9 web sessions and Passport API guard, without a remote
 * subject provider. Keep the bounded site token lifetimes in direct mode.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
declare(strict_types=1);
namespace FireflyIII\Providers;

use Illuminate\Foundation\Support\Providers\AuthServiceProvider as ServiceProvider;
use Laravel\Passport\Passport;

class AuthServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        umask(0077);
        if (config('auth.defaults.guard') !== 'web') {
            throw new \LogicException('Expected the native finance web guard.');
        }
        Passport::tokensExpireIn(now()->addMinutes(15));
        Passport::personalAccessTokensExpireIn(now()->addMinutes(15));
        Passport::refreshTokensExpireIn(now()->addMinutes(15));
    }
}
