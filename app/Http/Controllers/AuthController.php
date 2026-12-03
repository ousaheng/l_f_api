<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Contracts\Validation\Validator as ValidatorContract;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use PHPOpenSourceSaver\JWTAuth\Exceptions\TokenExpiredException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\TokenInvalidException;
use PHPOpenSourceSaver\JWTAuth\Facades\JWTAuth;

class AuthController extends Controller
{
    private const LOGIN_EMAIL_LIMIT = 5;

    private const LOGIN_IP_LIMIT = 30;

    private const LOGIN_DECAY_SECONDS = 60;

    public function register(Request $request): JsonResponse
    {
        $this->normalizeEmail($request);

        $validator = Validator::make($request->all(), [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'string', 'email', 'max:255', 'unique:users,email'],
            'password' => ['required', 'string', 'min:12'],
        ]);

        if ($validator->fails()) {
            return $this->validationFailure($validator);
        }

        $user = User::create($validator->validated());
        $token = JWTAuth::fromUser($user);

        return $this->tokenResponse($user, $token, 'Account created successfully.', 201);
    }

    public function login(Request $request): JsonResponse
    {
        $this->normalizeEmail($request);

        $validator = Validator::make($request->all(), [
            'email' => ['required', 'string', 'email'],
            'password' => ['required', 'string'],
        ]);

        if ($validator->fails()) {
            return $this->validationFailure($validator);
        }

        $credentials = $validator->validated();
        $emailKey = $this->emailLoginRateLimitKey($credentials['email'], $request);
        $ipKey = $this->ipLoginRateLimitKey($request);

        if (
            RateLimiter::tooManyAttempts($emailKey, self::LOGIN_EMAIL_LIMIT)
            || RateLimiter::tooManyAttempts($ipKey, self::LOGIN_IP_LIMIT)
        ) {
            $retryAfter = max(
                RateLimiter::availableIn($emailKey),
                RateLimiter::availableIn($ipKey),
            );

            return response()->json([
                'success' => false,
                'message' => "Too many login attempts. Please try again in {$retryAfter} seconds.",
                'errors' => [],
            ], 429)->header('Retry-After', $retryAfter);
        }

        $user = User::where('email', $credentials['email'])->first();

        if ($user === null || ! Hash::check($credentials['password'], $user->password)) {
            RateLimiter::hit($emailKey, self::LOGIN_DECAY_SECONDS);
            RateLimiter::hit($ipKey, self::LOGIN_DECAY_SECONDS);

            return response()->json([
                'success' => false,
                'message' => 'Invalid credentials',
                'errors' => ['email' => ['Invalid credentials.']],
            ], 401);
        }

        RateLimiter::clear($emailKey);

        return $this->tokenResponse(
            $user,
            JWTAuth::fromUser($user),
            'Logged in successfully.',
        );
    }

    public function logout(): JsonResponse
    {
        auth('api')->logout();

        return response()->json([
            'success' => true,
            'message' => 'Logged out successfully.',
        ]);
    }

    public function refresh(Request $request): JsonResponse
    {
        $refreshToken = $request->bearerToken();

        if ($refreshToken === null) {
            $validator = Validator::make($request->all(), [
                'refresh_token' => ['required', 'string'],
            ]);

            if ($validator->fails()) {
                return $this->validationFailure($validator);
            }

            $refreshToken = $validator->validated()['refresh_token'];
        }

        try {
            $accessToken = JWTAuth::setToken($refreshToken)->refresh();
        } catch (TokenExpiredException|TokenInvalidException $exception) {
            return $this->unauthenticated();
        }

        return response()->json([
            'success' => true,
            'message' => 'Token refreshed successfully.',
            'data' => [
                'access_token' => $accessToken,
                'token_type' => 'bearer',
                'expires_in' => JWTAuth::factory()->getTTL() * 60,
            ],
        ]);
    }

    public function me(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return $this->unauthenticated();
        }

        return response()->json([
            'success' => true,
            'message' => 'OK',
            'data' => [
                'user' => $this->userData($user),
            ],
        ]);
    }

    private function tokenResponse(User $user, string $token, string $message, int $status = 200): JsonResponse
    {
        return response()->json([
            'success' => true,
            'message' => $message,
            'data' => [
                'access_token' => $token,
                'token_type' => 'bearer',
                'expires_in' => JWTAuth::factory()->getTTL() * 60,
                'user' => $this->userData($user),
            ],
        ], $status);
    }

    /**
     * @return array{id: string, name: string, email: string, avatar: null}
     */
    private function userData(User $user): array
    {
        return [
            'id' => (string) $user->getKey(),
            'name' => $user->name,
            'email' => $user->email,
            'avatar' => null,
        ];
    }

    private function validationFailure(ValidatorContract $validator): JsonResponse
    {
        return response()->json([
            'success' => false,
            'message' => 'The given data was invalid.',
            'errors' => $validator->errors(),
        ], 422);
    }

    private function normalizeEmail(Request $request): void
    {
        $email = $request->input('email');

        if (is_string($email)) {
            $request->merge(['email' => Str::lower(trim($email))]);
        }
    }

    private function emailLoginRateLimitKey(string $email, Request $request): string
    {
        return 'auth-login:email:'.hash('sha256', $email.'|'.$request->ip());
    }

    private function ipLoginRateLimitKey(Request $request): string
    {
        return 'auth-login:ip:'.hash('sha256', (string) $request->ip());
    }

    private function unauthenticated(): JsonResponse
    {
        return response()->json([
            'success' => false,
            'message' => 'Unauthenticated.',
            'errors' => [],
        ], 401);
    }
}
