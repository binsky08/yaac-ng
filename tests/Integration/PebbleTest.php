<?php

namespace binsky\yaac\Tests\Integration;

use binsky\yaac\Client;
use binsky\yaac\Data\Certificate;
use binsky\yaac\Data\Order;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\ChallengeFailedException;
use binsky\yaac\Tests\Support\AssertsBadNonceRetries;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\Pebble\ChallTestSrv;
use binsky\yaac\Tests\Support\Pebble\PebbleClient;
use binsky\yaac\Tests\Support\RecordingHttpClient;
use DateTime;
use DateTimeZone;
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
    use AssertsBadNonceRetries;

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
        $client = $this->createClient();
        $first = $client->getAccount();
        $second = $this->createClient()->getAccount();
        // fetches the account data with POST-as-GET
        $refreshed = $client->getAccount();

        self::assertTrue($first->isValid());
        self::assertStringStartsWith('https://', $first->getAccountURL());
        self::assertSame($first->getAccountURL(), $second->getAccountURL(), 'The stored account key must be reused');
        self::assertSame($first->getAccountURL(), $refreshed->getAccountURL());
        self::assertTrue($refreshed->isValid());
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

    /**
     * Without a domain of at most 64 characters, the CSR has an empty subject
     */
    public function testIssuesCertificateForDomainsTooLongForTheCommonName(): void
    {
        $client = $this->createClient();
        $domain = str_repeat('a', 60) . '.' . $this->randomDomain();
        self::assertGreaterThan(64, strlen($domain));

        $order = $client->createOrder([$domain]);
        foreach ($client->authorize($order) as $authorization) {
            $file = $authorization->getFile();
            $this->challTestSrv->addHttp01($file->getFilename(), $file->getContents());
            self::assertTrue($client->validate($authorization->getHttpChallenge()));
        }
        $certificate = $client->getCertificate($order, delay: 1, respectRetryAfterBelowNSeconds: 1);

        self::assertSame([], openssl_csr_get_subject($certificate->getCsr()));
        $this->assertCertificateFor($certificate, [$domain]);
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
        self::assertNull($authorization->getHttpChallenge(), 'Wildcards can only be validated via DNS-01');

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

    /**
     * Pebble answers the finalization with "processing" and a Retry-After header (5 seconds in its test configuration),
     * randomly as seconds or as HTTP date
     */
    public function testFinalizationWaitsAsLongAsRetryAfterAsks(): void
    {
        $http = new RecordingHttpClient(new HttpClient(['verify' => false]));
        $client = $this->createClient(['http_client' => $http]);
        $order = $this->createValidatedOrder($client);

        $client->getCertificate($order, delay: 0);

        [$finalize, $wait] = $this->waitAfterFinalization($http, $order);
        $expected = $this->retryAfterSeconds($finalize);
        self::assertGreaterThan(1, $expected, 'Pebble must ask to wait, check its retryAfter configuration');
        // an HTTP date has no fractions of seconds, so the client may wait up to one second less
        self::assertGreaterThanOrEqual($expected - 1, $wait);
        self::assertLessThan($expected + 2, $wait);
    }

    public function testFinalizationWaitsAtMostTheGivenMaximum(): void
    {
        $http = new RecordingHttpClient(new HttpClient(['verify' => false]));
        $client = $this->createClient(['http_client' => $http]);
        $order = $this->createValidatedOrder($client);

        $client->getCertificate($order, delay: 0, respectRetryAfterBelowNSeconds: 1);

        [$finalize, $wait] = $this->waitAfterFinalization($http, $order);
        self::assertGreaterThan(1, $this->retryAfterSeconds($finalize));
        self::assertGreaterThanOrEqual(1.0, $wait);
        self::assertLessThan(2.5, $wait);
    }

    public function testUsesTheNoncesOfPebblesResponses(): void
    {
        $http = new RecordingHttpClient(new HttpClient(['verify' => false]));
        $client = $this->createClient(['http_client' => $http]);
        $order = $this->createValidatedOrder($client);
        $client->getCertificate($order, delay: 1, respectRetryAfterBelowNSeconds: 1);

        $signedRequests = array_filter($http->exchanges, static fn(array $exchange) => $exchange['request']->getMethod() === 'POST');
        self::assertGreaterThan(5, count($signedRequests));
        self::assertCount(1, $http->exchangesWith('HEAD', $client->getUrl(Client::DIRECTORY_NEW_NONCE)));
    }

    /**
     * Pebble rejects 5% of all nonces with badNonce by default (PEBBLE_WFE_NONCEREJECT)
     */
    public function testRetriesRequestsRejectedWithBadNonce(): void
    {
        $http = new RecordingHttpClient(new HttpClient(['verify' => false]));
        $client = $this->createClient(['http_client' => $http]);
        $order = $client->createOrder([$this->randomDomain()]);

        // fetch the order until Pebble rejected a nonce, which takes 20 attempts on average
        for ($attempt = 0; $attempt < 500 && $http->badNonceRejections() === []; $attempt++) {
            self::assertSame($order->getURL(), $client->getOrder($order->getURL())->getURL());
        }

        $rejections = $http->badNonceRejections();
        self::assertNotEmpty($rejections, 'Pebble must reject nonces, is PEBBLE_WFE_NONCEREJECT=0 set?');
        foreach ($rejections as ['rejected' => $rejected, 'next' => $retry]) {
            self::assertRetriedWithTheNonceOfTheRejection($rejected, $retry);
            // the retry may be rejected again by chance, then it is checked as the next rejection
            if (!in_array($retry, array_column($rejections, 'rejected'), true)) {
                // 201 if the rejected request was the registration (newAccount) or newOrder
                self::assertContains(
                    $retry['response']->getStatusCode(),
                    [200, 201],
                    'Pebble must accept the nonce it offered'
                );
            }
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

    private function createClient(array $config = []): PebbleClient
    {
        return new PebbleClient($config + [
                'username' => 'integration@yaac-ng.test',
                'fs' => $this->filesystem,
                'baseUriOverride' => $this->directoryUrl,
                'key_length' => 2048,
            ], getenv('CHALLTESTSRV_HTTP01') ?: '127.0.0.1:5002');
    }

    /**
     * Creates an order for a random domain and validates it via HTTP-01
     */
    private function createValidatedOrder(PebbleClient $client): Order
    {
        $order = $client->createOrder([$this->randomDomain()]);
        foreach ($client->authorize($order) as $authorization) {
            $file = $authorization->getFile();
            $this->challTestSrv->addHttp01($file->getFilename(), $file->getContents());
            self::assertTrue($client->validate($authorization->getHttpChallenge()));
        }

        return $order;
    }

    /**
     * @return array{0: array, 1: float} the recorded finalize exchange and the seconds until the order was polled
     */
    private function waitAfterFinalization(RecordingHttpClient $http, Order $order): array
    {
        // a finalization rejected with badNonce (Pebble's random nonce rejection) is retried
        $finalize = array_values(array_filter(
            $http->exchangesWith('POST', $order->getFinalizeURL()),
            static fn(array $exchange) => $exchange['response']->getStatusCode() === 200
        ));
        self::assertCount(1, $finalize);
        self::assertSame('processing', json_decode((string)$finalize[0]['response']->getBody(), true)['status']);

        $polls = array_filter(
            $http->exchangesWith('POST', $order->getURL()),
            static fn(array $exchange) => $exchange['sentAt'] > $finalize[0]['receivedAt']
        );
        self::assertNotEmpty($polls, 'The order must be polled after the finalization');

        return [$finalize[0], reset($polls)['sentAt'] - $finalize[0]['receivedAt']];
    }

    /**
     * Seconds the Retry-After header of a recorded exchange asks to wait, in either of the formats Pebble sends
     */
    private function retryAfterSeconds(array $exchange): int
    {
        $retryAfter = $exchange['response']->getHeaderLine('Retry-After');
        if (preg_match('/^\d+$/', $retryAfter)) {
            return (int)$retryAfter;
        }

        $date = DateTime::createFromFormat('D, d M Y H:i:s \G\M\T', $retryAfter, new DateTimeZone('UTC'));
        self::assertNotFalse($date, "Unexpected Retry-After header '$retryAfter'");

        return $date->getTimestamp() - (int)floor($exchange['receivedAt']);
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
