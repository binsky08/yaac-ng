<?php

namespace binsky\yaac\Tests\Support;

use League\Flysystem\Filesystem;
use RuntimeException;

/**
 * Shared, lazily created test fixtures.
 *
 * Key generation is comparatively slow, so keys are created once per test run and reused.
 */
final class Fixtures
{
    /** @var array<string, string> */
    private static array $keys = [];

    /**
     * PEM encoded unencrypted RSA private key, cached by name
     */
    public static function rsaKey(string $name = 'default', int $bits = 2048): string
    {
        return self::$keys["rsa-$name-$bits"] ??= self::export(openssl_pkey_new([
            'private_key_bits' => $bits,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]));
    }

    /**
     * PEM encoded unencrypted EC private key, cached by curve
     */
    public static function ecKey(string $curve = 'secp384r1'): string
    {
        return self::$keys["ec-$curve"] ??= self::export(openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $curve,
        ]));
    }

    /**
     * An in-memory Flysystem filesystem, compatible with Flysystem 1.x and 3.x
     */
    public static function memoryFilesystem(): Filesystem
    {
        if (class_exists(\League\Flysystem\InMemory\InMemoryFilesystemAdapter::class)) {
            return new Filesystem(new \League\Flysystem\InMemory\InMemoryFilesystemAdapter());
        }
        if (class_exists(\League\Flysystem\Memory\MemoryAdapter::class)) {
            return new Filesystem(new \League\Flysystem\Memory\MemoryAdapter());
        }

        throw new RuntimeException('league/flysystem-memory is required to run the tests');
    }

    /**
     * Base64url encoding without padding (RFC 7515, appendix C), implemented independently of the library
     */
    public static function base64UrlEncode(string $data): string
    {
        return str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($data));
    }

    public static function base64UrlDecode(string $data): string
    {
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64url data: ' . $data);
        }

        return $decoded;
    }

    /**
     * RFC 7638 JWK thumbprint of the RSA key contained in the given private key PEM
     */
    public static function thumbprintOfKey(string $privateKeyPem): string
    {
        $details = openssl_pkey_get_details(openssl_pkey_get_private($privateKeyPem));

        return Jwk::thumbprint([
            'kty' => 'RSA',
            'n' => self::base64UrlEncode($details['rsa']['n']),
            'e' => self::base64UrlEncode($details['rsa']['e']),
        ]);
    }

    private static function export($key): string
    {
        if ($key === false || !openssl_pkey_export($key, $pem)) {
            throw new RuntimeException('Could not generate a test key: ' . openssl_error_string());
        }

        return $pem;
    }
}
