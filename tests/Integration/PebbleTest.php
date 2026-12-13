<?php

namespace binsky\yaac\Tests\Integration;

use binsky\yaac\Client;
use binsky\yaac\Data\Certificate;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\ChallengeFailedException;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\Pebble\ChallTestSrv;
use binsky\yaac\Tests\Support\Pebble\PebbleClient;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Exception\GuzzleException;
use League\Flysystem\Filesystem;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

/**
 * End-to-end tests against Pebble, Let's Encrypt's ACME test server, with pebble-challtestsrv answering the challenges.
 *
 * Skipped unless PEBBLE_DIRECTORY_URL is set; once it is set, an unreachable Pebble fails the tests.
 * Start the servers with `tests/pebble.sh start`, see the README.
 *
 * Environment:
 * - PEBBLE_DIRECTORY_URL     e.g. https://localhost:14000/dir
 * - CHALLTESTSRV_URL         management API of pebble-challtestsrv, default http://localhost:8055
 * - CHALLTESTSRV_HTTP01      address of its HTTP-01 server, default 127.0.0.1:5002
 */
#[Group('integration')]
final class PebbleTest extends TestCase
{
    private Filesystem $filesystem;
    private ChallTestSrv $challTestSrv;
    private string $directoryUrl;

    protected function setUp(): void
    {
        $directoryUrl = getenv('PEBBLE_DIRECTORY_URL');
        if (!$directoryUrl) {
            self::markTestSkipped('PEBBLE_DIRECTORY_URL is not set, see tests/pebble.sh');
        }
        $this->directoryUrl = $directoryUrl;

        try {
            (new HttpClient(['verify' => false, 'timeout' => 5]))->get($directoryUrl);
        } catch (GuzzleException $exception) {
            self::fail("Pebble is not reachable at $directoryUrl: " . $exception->getMessage());
        }

        $this->filesystem = Fixtures::memoryFilesystem();
        $this->challTestSrv = new ChallTestSrv(getenv('CHALLTESTSRV_URL') ?: 'http://localhost:8055');
    }

    protected function tearDown(): void
    {
        if (isset($this->challTestSrv)) {
            $this->challTestSrv->reset();
        }
    }

    public function testRegistersAndReusesAccount(): void
    {
        $first = $this->createClient()->getAccount();
        $second = $this->createClient()->getAccount();

        self::assertTrue($first->isValid());
        self::assertStringStartsWith('https://', $first->getAccountURL());
        self::assertSame($first->getAccountURL(), $second->getAccountURL(), 'The stored account key must be reused');
    }

    public function testIssuesCertificateUsingHttp01(): void
    {
        $client = $this->createClient();
        $domain = $this->randomDomain();
        $domains = [$domain, 'www.' . $domain];

        $order = $client->createOrder($domains);
        self::assertSame('pending', $order->getStatus());
        self::assertFalse($client->isReady($order));

        $authorizations = $client->authorize($order);
        self::assertCount(2, $authorizations);
        foreach ($authorizations as $authorization) {
            $file = $authorization->getFile();
            $this->challTestSrv->addHttp01($file->getFilename(), $file->getContents());

            self::assertTrue($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
            self::assertTrue($client->validate($authorization->getHttpChallenge()), 'Pebble must accept the HTTP-01 response');
        }

        self::assertTrue($client->isReady($order));
        $certificate = $client->getCertificate($order);

        $this->assertCertificateFor($certificate, $domains);
        self::assertSame('valid', $client->getOrder($order->getURL())->getStatus());
    }

    public function testIssuesWildcardCertificateForEcKeyUsingDns01(): void
    {
        $client = $this->createClient();
        $domain = $this->randomDomain();
        $key = Fixtures::ecKey('secp384r1');

        $order = $client->createOrder(['*.' . $domain]);

        $authorizations = $client->authorize($order);
        self::assertCount(1, $authorizations);
        $authorization = $authorizations[0];
        self::assertSame($domain, $authorization->getDomain(), 'Wildcard authorizations are for the base domain');
        self::assertFalse($authorization->getHttpChallenge(), 'Wildcards can only be validated via DNS-01');

        $record = $authorization->getTxtRecord();
        self::assertSame('_acme-challenge.' . $domain, $record->getName());
        $this->challTestSrv->setTxt($record->getName(), $record->getValue());
        self::assertTrue($client->validate($authorization->getDnsChallenge()), 'Pebble must accept the DNS-01 response');

        $certificate = $client->getCertificate($order, privateKey: $key);

        self::assertSame($key, $certificate->getPrivateKey());
        $this->assertCertificateFor($certificate, ['*.' . $domain]);
    }

    public function testFailedValidationRaisesTheValidationError(): void
    {
        $client = $this->createClient();
        $domain = $this->randomDomain();
        $authorization = $client->authorize($client->createOrder([$domain]))[0];

        try {
            // the challenge file is not served
            $client->validate($authorization->getHttpChallenge());
            self::fail('Expected a ChallengeFailedException');
        } catch (ChallengeFailedException $exception) {
            self::assertSame('invalid', $exception->getAuthorizationData()['status']);
            self::assertSame('urn:ietf:params:acme:error:unauthorized', $exception->getType());
            self::assertStringStartsWith(
                "Validation of the http-01 challenge for $domain failed: urn:ietf:params:acme:error:unauthorized (",
                $exception->getMessage()
            );
        }
    }

    public function testRejectedIdentifiersRaiseAcmeErrors(): void
    {
        $client = $this->createClient();

        try {
            // listed in the domainBlocklist of Pebble's default configuration
            $client->createOrder(['blocked-domain.example']);
            self::fail('Expected an AcmeException');
        } catch (AcmeException $exception) {
            self::assertSame(400, $exception->getResponse()->getStatusCode());
            self::assertStringContainsString(
                'urn:ietf:params:acme:error:rejectedIdentifier',
                (string)$exception->getResponse()->getBody()
            );
        }
    }

    private function createClient(): PebbleClient
    {
        return new PebbleClient([
            'username' => 'integration@yaac-ng.test',
            'fs' => $this->filesystem,
            'baseUriOverride' => $this->directoryUrl,
            'key_length' => 2048,
        ], getenv('CHALLTESTSRV_HTTP01') ?: '127.0.0.1:5002');
    }

    private function randomDomain(): string
    {
        return bin2hex(random_bytes(6)) . '.yaac-ng.test';
    }

    /**
     * @param string[] $domains
     */
    private function assertCertificateFor(Certificate $certificate, array $domains): void
    {
        $leaf = $certificate->getCertificate(false);
        $parsed = openssl_x509_parse($leaf);

        self::assertTrue(openssl_x509_check_private_key($leaf, $certificate->getPrivateKey()));
        // Pebble does not copy the CN into the certificate, so only the SANs are checked
        $sans = array_map('trim', explode(',', $parsed['extensions']['subjectAltName']));
        sort($sans);
        $expected = array_map(static fn(string $domain) => 'DNS:' . $domain, $domains);
        sort($expected);
        self::assertSame($expected, $sans);

        [$intermediate] = explode("\n-----END CERTIFICATE-----", $certificate->getIntermediate());
        $intermediate .= "\n-----END CERTIFICATE-----";
        self::assertSame(1, openssl_x509_verify($leaf, openssl_pkey_get_public($intermediate)), 'Leaf must be signed by the intermediate');
        self::assertSame($parsed['validTo_time_t'], $certificate->getExpiryDate()->getTimestamp());
        self::assertGreaterThan(time(), $certificate->getExpiryDate()->getTimestamp());
    }
}
