<?php

namespace binsky\yaac\Tests\Unit\Support;

use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\Jwk;
use PHPUnit\Framework\TestCase;

/**
 * The fake ACME server uses these helpers as an independent oracle, so they are verified against the RFCs here.
 */
final class JwkTest extends TestCase
{
    public function testThumbprintMatchesRfc7638Example(): void
    {
        $jwk = [
            'kty' => 'RSA',
            'n' => '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPeb'
                . 'WKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQ'
                . 'MicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2Nc'
                . 'Rwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
            'e' => 'AQAB',
            'alg' => 'RS256',
            'kid' => '2011-04-29',
        ];

        self::assertSame('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', Jwk::thumbprint($jwk));
    }

    public function testToPemReconstructsThePublicKey(): void
    {
        $private = openssl_pkey_get_private(Fixtures::rsaKey());
        $details = openssl_pkey_get_details($private);

        $pem = Jwk::toPem([
            'kty' => 'RSA',
            'n' => Fixtures::base64UrlEncode($details['rsa']['n']),
            'e' => Fixtures::base64UrlEncode($details['rsa']['e']),
        ]);

        self::assertSame($details['key'], $pem);
    }
}
