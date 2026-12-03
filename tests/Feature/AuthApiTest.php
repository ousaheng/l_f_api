<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use PHPOpenSourceSaver\JWTAuth\Facades\JWTAuth;
use Tests\TestCase;

class AuthApiTest extends TestCase
{
    use RefreshDatabase;

    public function test_registration_returns_user_and_a_jwt_access_token(): void
    {
        $response = $this->postJson('/api/auth/register', [
            'name' => 'Example User',
            'email' => 'user@example.com',
            'password' => 'a-strong-password',
        ]);

        $response
            ->assertCreated()
            ->assertJsonPath('success', true)
            ->assertJsonPath('data.user.id', '1')
            ->assertJsonPath('data.user.name', 'Example User')
            ->assertJsonPath('data.user.email', 'user@example.com')
            ->assertJsonPath('data.user.avatar', null)
            ->assertJsonPath('data.token_type', 'bearer')
            ->assertJsonPath('data.expires_in', 900)
            ->assertJsonStructure([
                'data' => ['access_token', 'token_type', 'expires_in', 'user'],
            ]);

        $user = User::firstOrFail();
        $this->assertTrue(Hash::check('a-strong-password', $user->password));
        $this->assertCount(3, explode('.', $response->json('data.access_token')));

        $this->withToken($response->json('data.access_token'))
            ->getJson('/api/auth/me')
            ->assertOk()
            ->assertJsonPath('data.user.email', 'user@example.com');
    }

    public function test_registration_returns_contract_validation_errors(): void
    {
        $this->postJson('/api/auth/register', [
            'name' => '',
            'email' => 'not-an-email',
            'password' => 'short',
        ])
            ->assertUnprocessable()
            ->assertJsonPath('success', false)
            ->assertJsonStructure(['message', 'errors' => ['name', 'email', 'password']]);
    }

    public function test_registration_normalizes_email_addresses(): void
    {
        $this->postJson('/api/auth/register', [
            'name' => 'Example User',
            'email' => '  USER@Example.COM ',
            'password' => 'a-strong-password',
        ])
            ->assertCreated()
            ->assertJsonPath('data.user.email', 'user@example.com');

        $this->assertDatabaseHas('users', ['email' => 'user@example.com']);
    }

    public function test_login_returns_invalid_credentials_and_a_jwt_access_token(): void
    {
        $user = User::factory()->create([
            'email' => 'user@example.com',
            'password' => 'a-strong-password',
        ]);

        $this->postJson('/api/auth/login', [
            'email' => $user->email,
            'password' => 'incorrect-password',
        ])
            ->assertUnauthorized()
            ->assertJsonPath('success', false)
            ->assertJsonPath('message', 'Invalid credentials');

        $this->postJson('/api/auth/login', [
            'email' => $user->email,
            'password' => 'a-strong-password',
        ])
            ->assertOk()
            ->assertJsonPath('success', true)
            ->assertJsonPath('data.user.email', $user->email)
            ->assertJsonPath('data.token_type', 'bearer')
            ->assertJsonStructure(['data' => ['access_token', 'token_type', 'expires_in', 'user']]);
    }

    public function test_login_is_rate_limited_after_repeated_invalid_credentials(): void
    {
        $user = User::factory()->create([
            'email' => 'user@example.com',
            'password' => 'a-strong-password',
        ]);

        foreach (range(1, 5) as $attempt) {
            $this->postJson('/api/auth/login', [
                'email' => $user->email,
                'password' => 'incorrect-password',
            ])->assertUnauthorized();
        }

        $this->postJson('/api/auth/login', [
            'email' => $user->email,
            'password' => 'incorrect-password',
        ])
            ->assertTooManyRequests()
            ->assertHeader('Retry-After');
    }

    public function test_me_requires_a_valid_jwt_access_token(): void
    {
        $this->getJson('/api/auth/me')
            ->assertUnauthorized()
            ->assertJsonPath('success', false);

        $this->withToken('invalid-token')
            ->getJson('/api/auth/me')
            ->assertUnauthorized()
            ->assertJsonPath('message', 'Unauthenticated.');

        $user = User::factory()->create();

        $this->withToken(JWTAuth::fromUser($user))
            ->getJson('/api/auth/me')
            ->assertOk()
            ->assertJsonPath('data.user.email', $user->email);
    }

    public function test_refresh_rotates_jwt_and_invalidates_the_previous_token(): void
    {
        $user = User::factory()->create();
        $accessToken = JWTAuth::fromUser($user);

        $this->travel(16)->minutes();

        $this->withToken($accessToken)
            ->getJson('/api/auth/me')
            ->assertUnauthorized();

        $response = $this->withToken($accessToken)->postJson('/api/auth/refresh');

        $response
            ->assertOk()
            ->assertJsonPath('success', true)
            ->assertJsonPath('data.token_type', 'bearer')
            ->assertJsonStructure(['data' => ['access_token', 'token_type', 'expires_in']]);

        $this->withToken($accessToken)
            ->getJson('/api/auth/me')
            ->assertUnauthorized();

        Auth::forgetGuards();
        JWTAuth::unsetToken();
        app('tymon.jwt')->unsetToken();

        $this->withToken($response->json('data.access_token'))
            ->getJson('/api/auth/me')
            ->assertOk()
            ->assertJsonPath('data.user.email', $user->email);

        $this->withToken($accessToken)
            ->postJson('/api/auth/refresh')
            ->assertUnauthorized();
    }

    public function test_logout_revokes_the_current_jwt(): void
    {
        $user = User::factory()->create();
        $accessToken = JWTAuth::fromUser($user);

        $this->withToken($accessToken)
            ->postJson('/api/auth/logout')
            ->assertOk()
            ->assertJsonPath('success', true);

        $this->withToken($accessToken)
            ->getJson('/api/auth/me')
            ->assertUnauthorized();
    }
}
