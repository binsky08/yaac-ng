<?php

namespace binsky\yaac\Tests\Unit;

use binsky\yaac\Exceptions\CertificateParsingException;
use binsky\yaac\Exceptions\CertificateSigningRequestException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Helper;
use binsky\yaac\Tests\Support\Der;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\TestCa;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class HelperTest extends TestCase
{
    #[DataProvider('safeStringProvider')]
    public function testToSafeStringIsUnpaddedBase64Url(string $input, string $expected): void
    {
        self::assertSame($expected, Helper::toSafeString($input));
    }

    public static function safeStringProvider(): array
    {
        return [
            'empty' => ['', ''],
            'no padding needed' => ['abc', 'YWJj'],
            'one padding char stripped' => ['ab', 'YWI'],
            'two padding chars stripped' => ['a', 'YQ'],
            '+ becomes -' => ["\xfb\xef", '--8'],
            '/ becomes _' => ["\xff\xff", '__8'],
            'RFC 7515 appendix C' => [
                "\x03\xec\xff\xf0\x00\x00\x01\x01\xff\xff\xff\xfe",
                'A-z_8AAAAQH____-',
            ],
        ];
    }

    public function testJwkThumbprintMatchesRfc7638Example(): void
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

        self::assertSame('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', Helper::getJwkThumbprint($jwk));
    }

    public function testJwkThumbprintOfEcKeysUsesTheRequiredMembersInLexicographicOrder(): void
    {
        $jwk = ['y' => 'y-value', 'x' => 'x-value', 'kty' => 'EC', 'crv' => 'P-256', 'kid' => 'ignored'];

        self::assertSame(
            Fixtures::base64UrlEncode(hash('sha256', '{"crv":"P-256","kty":"EC","x":"x-value","y":"y-value"}', true)),
            Helper::getJwkThumbprint($jwk)
        );
    }

    #[DataProvider('invalidJwkProvider')]
    public function testJwkThumbprintRejectsInvalidJwks(array $jwk, string $message): void
    {
        $this->expectException(GenericYaacException::class);
        $this->expectExceptionMessage($message);

        Helper::getJwkThumbprint($jwk);
    }

    public static function invalidJwkProvider(): array
    {
        return [
            'unsupported key type' => [['kty' => 'oct', 'k' => 'secret'], 'Unsupported JWK key type for the thumbprint'],
            'missing key type' => [['n' => 'n', 'e' => 'e'], 'Unsupported JWK key type for the thumbprint'],
            'missing member' => [['kty' => 'RSA', 'n' => 'n'], 'The JWK is missing the "e" member'],
        ];
    }

    public function testJsonEncodeKeepsTheFlags(): void
    {
        self::assertSame('{"url":"https:\/\/acme.test"}', Helper::jsonEncode(['url' => 'https://acme.test']));
        self::assertSame('{"url":"https://acme.test"}', Helper::jsonEncode(['url' => 'https://acme.test'], JSON_UNESCAPED_SLASHES));
    }

    public function testJsonEncodeRejectsInvalidUtf8(): void
    {
        try {
            Helper::jsonEncode(['value' => "\xff.example.org"]);
            self::fail('Expected a GenericYaacException');
        } catch (GenericYaacException $exception) {
            self::assertStringStartsWith('Could not encode the data as JSON: Malformed UTF-8', $exception->getMessage());
            self::assertInstanceOf(\JsonException::class, $exception->getPrevious());
        }
    }

    public function testToSafeStringRoundTrips(): void
    {
        $data = random_bytes(257);

        self::assertSame($data, Fixtures::base64UrlDecode(Helper::toSafeString($data)));
    }

    public function testGetNewKeyCreatesRsaKeyOfRequestedLength(): void
    {
        $pem = Helper::getNewKey(2048);

        $key = openssl_pkey_get_private($pem);
        self::assertNotFalse($key, 'getNewKey() must return a PEM encoded private key');
        $details = openssl_pkey_get_details($key);
        self::assertSame(OPENSSL_KEYTYPE_RSA, $details['type']);
        self::assertSame(2048, $details['bits']);
        self::assertStringStartsWith('-----BEGIN PRIVATE KEY-----', $pem);
    }

    public function testGetNewKeyCreatesDistinctKeys(): void
    {
        self::assertNotSame(Helper::getNewKey(2048), Helper::getNewKey(2048));
    }

    public function testGetNewKeyRejectsTooShortKeys(): void
    {
        $this->expectException(OpensslKeyParsingException::class);
        $this->expectExceptionMessage('Could not generate an RSA key of 128 bits');

        @Helper::getNewKey(128);
    }

    public function testGetCsrRejectsDomainsThatWouldInjectIntoTheOpensslConfiguration(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid domain "example.org\nRANDFILE=/etc/passwd"');

        Helper::getCsr(["example.org\nRANDFILE=/etc/passwd"], Fixtures::rsaKey());
    }

    public function testGetCsrRejectsAnInvalidKey(): void
    {
        $this->expectException(CertificateSigningRequestException::class);
        $this->expectExceptionMessage('Could not create a CSR');

        @Helper::getCsr(['example.org'], 'not a key');
    }

    public function testSplitChainFailsCleanlyWhenPcreFails(): void
    {
        $chain = TestCa::certificate();
        $limit = ini_set('pcre.backtrack_limit', '1');

        try {
            $this->expectException(CertificateParsingException::class);
            $this->expectExceptionMessage('Could not parse certificate string');

            Helper::splitChain($chain);
        } finally {
            ini_set('pcre.backtrack_limit', (string)$limit);
        }
    }

    public function testGetCsrUsesFirstDomainAsCommonNameAndAllDomainsAsSubjectAltNames(): void
    {
        $key = Fixtures::rsaKey();
        $domains = ['www.example.org', 'example.org', '*.example.net'];

        $csr = Helper::getCsr($domains, $key);

        self::assertStringStartsWith('-----BEGIN CERTIFICATE REQUEST-----', $csr);
        self::assertStringEndsWith('-----END CERTIFICATE REQUEST-----', $csr, 'CSR must be trimmed');
        self::assertSame(
            ['CN' => 'www.example.org'],
            openssl_csr_get_subject($csr),
            'The first domain must be the common name and the only subject attribute'
        );
        self::assertSame($domains, Der::subjectAltDnsNames(Helper::toDer($csr)));
    }

    public function testGetCsrAcceptsCommonNameOfMaximumLength(): void
    {
        $domain = str_repeat('a', 52) . '.example.org';
        self::assertSame(64, strlen($domain));

        $csr = Helper::getCsr([$domain], Fixtures::rsaKey());

        self::assertSame($domain, openssl_csr_get_subject($csr)['CN']);
    }

    public function testGetCsrUsesFirstDomainThatFitsIntoTheCommonName(): void
    {
        $tooLong = str_repeat('a', 53) . '.example.org';
        self::assertSame(65, strlen($tooLong));
        $domains = [$tooLong, 'example.org', 'www.example.org'];

        $csr = Helper::getCsr($domains, Fixtures::rsaKey());

        self::assertSame(['CN' => 'example.org'], openssl_csr_get_subject($csr));
        self::assertSame($domains, Der::subjectAltDnsNames(Helper::toDer($csr)), 'Long domains must stay in the SANs');
    }

    public function testGetCsrOmitsCommonNameWhenNoDomainFits(): void
    {
        $domains = [str_repeat('a', 53) . '.example.org', str_repeat('b', 60) . '.example.org'];

        $csr = Helper::getCsr($domains, Fixtures::rsaKey());

        self::assertSame([], openssl_csr_get_subject($csr), 'The subject stays empty');
        self::assertSame($domains, Der::subjectAltDnsNames(Helper::toDer($csr)));
    }

    public function testGetCsrIsBoundToTheGivenKey(): void
    {
        $key = Fixtures::rsaKey();

        $csr = Helper::getCsr(['example.org'], $key);

        $csrPublicKey = openssl_pkey_get_details(openssl_csr_get_public_key($csr))['key'];
        $expected = openssl_pkey_get_details(openssl_pkey_get_private($key))['key'];
        self::assertSame($expected, $csrPublicKey);
    }

    public function testGetCsrSupportsEcKeys(): void
    {
        $key = Fixtures::ecKey('secp384r1');

        $csr = Helper::getCsr(['example.org'], $key);

        $details = openssl_pkey_get_details(openssl_csr_get_public_key($csr));
        self::assertSame(OPENSSL_KEYTYPE_EC, $details['type']);
        self::assertSame('secp384r1', $details['ec']['curve_name']);
    }

    public function testToDerDecodesPemBody(): void
    {
        $csr = Helper::getCsr(['example.org'], Fixtures::rsaKey());
        $expected = base64_decode(implode('', array_slice(explode("\n", $csr), 1, -1)));

        self::assertSame($expected, Helper::toDer($csr));
    }

    public function testToDerHandlesWindowsLineEndings(): void
    {
        $csr = Helper::getCsr(['example.org'], Fixtures::rsaKey());

        self::assertSame(Helper::toDer($csr), Helper::toDer(str_replace("\n", "\r\n", $csr)));
    }

    public function testToDerIgnoresSurroundingWhitespace(): void
    {
        $csr = Helper::getCsr(['example.org'], Fixtures::rsaKey());

        self::assertSame(Helper::toDer($csr), Helper::toDer("\n" . $csr . "\n"), 'The footer must not end up in the DER');
        self::assertSame(Helper::toDer($csr), Helper::toDer(str_replace("\n", "\r\n", $csr) . "\r\n"));
    }

    public function testToDerRejectsInvalidBase64(): void
    {
        $this->expectException(CertificateParsingException::class);
        $this->expectExceptionMessage('Invalid PEM data, the content is no valid base64');

        Helper::toDer("-----BEGIN CERTIFICATE REQUEST-----\nnot base64!\n-----END CERTIFICATE REQUEST-----");
    }

    public function testGetCertExpiryDateReturnsNotAfter(): void
    {
        $certificate = TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org'], 30);

        $expiry = Helper::getCertExpiryDate($certificate);

        self::assertSame(openssl_x509_parse($certificate)['validTo_time_t'], $expiry->getTimestamp());
        self::assertEqualsWithDelta(time() + 30 * 86400, $expiry->getTimestamp(), 120);
    }

    public function testGetCertExpiryDateUsesTheFirstCertificateOfAChain(): void
    {
        $leaf = TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org'], 30);

        $expiry = Helper::getCertExpiryDate($leaf . TestCa::certificate());

        self::assertSame(openssl_x509_parse($leaf)['validTo_time_t'], $expiry->getTimestamp());
    }

    public function testGetCertExpiryDateRejectsInvalidCertificates(): void
    {
        $this->expectException(CertificateParsingException::class);

        @Helper::getCertExpiryDate('not a certificate');
    }

    public function testGetKeyDetailsReturnsOpensslDetails(): void
    {
        $key = openssl_pkey_get_private(Fixtures::rsaKey());

        $details = Helper::getKeyDetails($key);

        self::assertSame(openssl_pkey_get_details($key), $details);
        self::assertArrayHasKey('n', $details['rsa']);
        self::assertArrayHasKey('e', $details['rsa']);
    }

    public function testSplitCertificateSeparatesLeafAndIntermediate(): void
    {
        $leaf = trim(TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org']));
        $intermediate = trim(TestCa::certificate());

        self::assertSame([$leaf, $intermediate], Helper::splitCertificate($leaf . "\n" . $intermediate . "\n"));
    }

    public function testSplitCertificateKeepsAdditionalChainCertificatesInTheIntermediatePart(): void
    {
        $leaf = trim(TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org']));
        $intermediate = trim(TestCa::certificate());
        $root = trim(TestCa::certificate());

        [$domain, $rest] = Helper::splitCertificate("$leaf\n$intermediate\n$root\n");

        self::assertSame($leaf, $domain);
        self::assertSame("$intermediate\n$root", $rest);
    }

    public function testSplitCertificateRejectsChainWithoutIntermediate(): void
    {
        $leaf = trim(TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org']));

        $this->expectException(CertificateParsingException::class);
        $this->expectExceptionMessage('The certificate chain contains no intermediate certificate');

        Helper::splitCertificate($leaf . "\n");
    }

    public function testSplitChainReturnsSingleCertificate(): void
    {
        $leaf = trim(TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org']));

        self::assertSame([$leaf], Helper::splitChain($leaf . "\n"));
    }

    public function testSplitCertificateAcceptsCrlfLineEndings(): void
    {
        $leaf = trim(TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org']));
        $intermediate = trim(TestCa::certificate());

        $chain = str_replace("\n", "\r\n", $leaf . "\n" . $intermediate . "\n");

        self::assertSame([$leaf, $intermediate], Helper::splitCertificate($chain), 'Certificates are returned with LF');
    }

    public function testSplitChainReturnsEveryCertificateInOrder(): void
    {
        $leaf = trim(TestCa::issue(Helper::getCsr(['example.org'], Fixtures::rsaKey()), ['example.org']));
        $intermediate = trim(TestCa::certificate());
        $crossSigned = trim(TestCa::issue(Helper::getCsr(['cross.example.org'], Fixtures::rsaKey()), ['cross.example.org']));

        $chain = "$leaf\r\n\r\n$intermediate\n  \n$crossSigned";

        self::assertSame([$leaf, $intermediate, $crossSigned], Helper::splitChain($chain));
    }

    #[DataProvider('invalidChainProvider')]
    public function testSplitCertificateRejectsInvalidChains(string $chain): void
    {
        $this->expectException(CertificateParsingException::class);
        $this->expectExceptionMessage('Could not parse certificate string');

        Helper::splitCertificate($chain);
    }

    public static function invalidChainProvider(): array
    {
        $single = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";

        return [
            'empty' => [''],
            'whitespace' => [" \n\r\n"],
            'garbage' => ['garbage'],
            'leading garbage' => ["garbage\n$single\n$single"],
            'text between certificates' => ["$single\nsubject=CN = example.org\n$single"],
            'trailing garbage' => ["$single\n$single\ngarbage"],
            'unterminated certificate' => ["$single\n-----BEGIN CERTIFICATE-----\nMIIB\n"],
            'private key' => ["-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"],
        ];
    }
}
