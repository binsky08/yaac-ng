<?php

namespace binsky\yaac\Tests\Support;

/**
 * Minimal, library independent JWK helpers used by the fake ACME server to verify what the client sends.
 */
final class Jwk
{
    /**
     * RFC 7638 thumbprint: SHA-256 over the required members in lexicographic order, without whitespace
     */
    public static function thumbprint(array $jwk): string
    {
        $canonical = '{"e":"' . $jwk['e'] . '","kty":"' . $jwk['kty'] . '","n":"' . $jwk['n'] . '"}';

        return Fixtures::base64UrlEncode(hash('sha256', $canonical, true));
    }

    /**
     * Convert an RSA JWK into a PEM encoded SubjectPublicKeyInfo, usable with openssl_verify()
     */
    public static function toPem(array $jwk): string
    {
        $rsaPublicKey = Der::sequence(
            Der::integer(Fixtures::base64UrlDecode($jwk['n']))
            . Der::integer(Fixtures::base64UrlDecode($jwk['e']))
        );
        // AlgorithmIdentifier { rsaEncryption, NULL }
        $algorithm = hex2bin('300d06092a864886f70d0101010500');
        $spki = Der::sequence($algorithm . Der::bitString($rsaPublicKey));

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($spki), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }
}
