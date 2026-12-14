<?php

namespace binsky\yaac\Tests\Support;

use binsky\yaac\AccountKey\AccountKeyInterface;

/**
 * An own AccountKeyInterface implementation, like one backed by an HSM or Vault, holding an RSA key in memory
 */
final class InMemoryAccountKey implements AccountKeyInterface
{
    public int $signatures = 0;

    public function __construct(private readonly string $privateKeyPem)
    {
    }

    public function getAlgorithm(): string
    {
        return 'RS256';
    }

    public function getJwk(): array
    {
        $details = openssl_pkey_get_details(openssl_pkey_get_private($this->privateKeyPem));

        return [
            'e' => Fixtures::base64UrlEncode($details['rsa']['e']),
            'kty' => 'RSA',
            'n' => Fixtures::base64UrlEncode($details['rsa']['n']),
        ];
    }

    public function sign(string $data): string
    {
        $this->signatures++;
        openssl_sign($data, $signature, $this->privateKeyPem, OPENSSL_ALGO_SHA256);

        return $signature;
    }
}
