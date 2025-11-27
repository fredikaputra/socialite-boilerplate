<?php

declare(strict_types=1);

namespace FredikaPutra\SocialiteBoilerplate;

use App\Models\User;
use Exception;
use Illuminate\Support\Facades\Auth;
use Laravel\Socialite\Socialite;

abstract class OAuthHandler
{
    abstract protected function getProvider(): string;

    abstract protected function getTokenField(): string;

    abstract protected function revokeToken(string $token): void;

    final public function redirect(): \Symfony\Component\HttpFoundation\RedirectResponse
    {
        return Socialite::driver($this->getProvider())->redirect();
    }

    final public function callback(): \Illuminate\Http\RedirectResponse
    {
        try {
            $socialUser = Socialite::driver($this->getProvider())->user();
            $tokenField = $this->getTokenField();

            if (Auth::check()) {
                Auth::user()->update([$tokenField => $socialUser->token]);

                return to_route('profile.update');
            }

            $user = User::updateOrCreate([
                'email' => $socialUser->email,
            ], [
                'name' => $socialUser->name,
                $tokenField => $socialUser->token,
            ]);

            Auth::login($user);

            return redirect()->intended();

        } catch (Exception) {
            return to_route(Auth::check() ? 'profile.update' : 'login')->with('status', 'An unexpected error occurred. Please try again.');
        }
    }

    final public function revoke(): \Illuminate\Http\RedirectResponse
    {
        $user = Auth::user();
        $tokenField = $this->getTokenField();

        if ($user->$tokenField) {
            try {
                $this->revokeToken($user->$tokenField);
            } catch (Exception) {
            }

            $user->update([$tokenField => null]);
        }

        return redirect()->route('profile.edit');
    }
}