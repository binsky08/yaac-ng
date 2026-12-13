<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\Data\Certificate;
use binsky\yaac\Data\Order;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\CertificateParsingException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Exceptions\OrderFailedException;
use binsky\yaac\Helper;
use binsky\yaac\Tests\Support\ClientTestCase;
use binsky\yaac\Tests\Support\Der;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\TestCa;
use binsky\yaac\Tests\Support\TestClient;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Order finalization and certificate retrieval
 */
final class CertificateTest extends ClientTestCase
{
    public function testIssuesCertificateWithGeneratedKey(): void
    {
        $client = $this->createClient();
        $order = $this->createReadyOrder($client, ['www.example.org', 'example.org']);

        $certificate = $client->getCertificate($order);

        $this->assertValidCertificate($certificate, $order, ['www.example.org', 'example.org']);

        $details = openssl_pkey_get_details(openssl_pkey_get_private($certificate->getPrivateKey()));
        self::assertSame(OPENSSL_KEYTYPE_RSA, $details['type']);
        self::assertSame(2048, $details['bits'], 'key_length must be honoured for generated certificate keys');
        self::assertNotSame(
            Fixtures::rsaKey('account'),
            $certificate->getPrivateKey(),
            'The certificate key must never be the account key'
        );
    }

    public function testIssuesCertificateWhenTheFirstDomainIsTooLongForTheCommonName(): void
    {
        $domains = [str_repeat('a', 53) . '.example.org', 'example.org'];
        $client = $this->createClient();
        $order = $this->createReadyOrder($client, $domains);

        $leaf = $client->getCertificate($order)->getCertificate(false);

        self::assertSame($domains, Der::subjectAltDnsNames(Helper::toDer($leaf)));
        self::assertSame('example.org', openssl_x509_parse($leaf)['subject']['CN']);
    }

    public function testEveryCertificateGetsANewKey(): void
    {
        $client = $this->createClient();

        $first = $client->getCertificate($this->createReadyOrder($client));
        $second = $client->getCertificate($this->createReadyOrder($client));

        self::assertNotSame($first->getPrivateKey(), $second->getPrivateKey());
    }

    #[DataProvider('suppliedKeyProvider')]
    public function testIssuesCertificateForSuppliedKey(string $key): void
    {
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $certificate = $client->getCertificate($order, privateKey: $key);

        self::assertSame($key, $certificate->getPrivateKey());
        $this->assertValidCertificate($certificate, $order, ['example.org', 'www.example.org']);
    }

    public static function suppliedKeyProvider(): array
    {
        return [
            'RSA' => [Fixtures::rsaKey('certificate')],
            'ECDSA P-256' => [Fixtures::ecKey('prime256v1')],
            'ECDSA P-384' => [Fixtures::ecKey('secp384r1')],
            'surrounding newlines' => ["\n" . Fixtures::rsaKey('certificate') . "\n"],
        ];
    }

    #[DataProvider('invalidKeyProvider')]
    public function testRejectsInvalidSuppliedKeysBeforeFinalizing(callable $key): void
    {
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        try {
            @$client->getCertificate($order, privateKey: $key());
            self::fail('Expected an OpensslKeyParsingException');
        } catch (OpensslKeyParsingException $exception) {
            self::assertSame('The private key must be an unencrypted PEM encoded private key', $exception->getMessage());
        }

        self::assertSame([], $this->acme->signedRequestsTo($order->getFinalizeURL()), 'The order must not be finalized');
    }

    public static function invalidKeyProvider(): array
    {
        return [
            'garbage' => [static fn() => 'garbage'],
            'empty' => [static fn() => ''],
            'broken PEM' => [static fn() => "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"],
            'public key' => [static fn() => openssl_pkey_get_details(openssl_pkey_get_private(Fixtures::rsaKey()))['key']],
            'encrypted key' => [static function () {
                openssl_pkey_export(openssl_pkey_get_private(Fixtures::rsaKey()), $pem, 'secret');

                return $pem;
            }],
            'certificate' => [static fn() => TestCa::certificate()],
            'file:// path to a valid key' => [static function () {
                $file = tempnam(sys_get_temp_dir(), 'yaac-test-key');
                file_put_contents($file, Fixtures::rsaKey());
                register_shutdown_function('unlink', $file);

                return 'file://' . $file;
            }],
        ];
    }

    public function testFinalizationOfAnOrderThatIsNotReadyFails(): void
    {
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);

        try {
            $client->getCertificate($order);
            self::fail('Expected an AcmeException');
        } catch (AcmeException $exception) {
            self::assertSame(403, $exception->getResponse()->getStatusCode());
            self::assertStringContainsString('orderNotReady', (string)$exception->getResponse()->getBody());
        }
    }

    public function testStripsEmptyLinesFromTheChain(): void
    {
        $this->acme->blankLineInChain = true;
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $certificate = $client->getCertificate($order);

        self::assertDoesNotMatchRegularExpression('/^\s*$/m', $certificate->getCertificate());
        $this->assertValidCertificate($certificate, $order, ['example.org', 'www.example.org']);
    }

    public function testNormalizesCrlfLineEndingsOfTheChain(): void
    {
        $this->acme->chainLineEnding = "\r\n";
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $certificate = $client->getCertificate($order);

        self::assertStringNotContainsString("\r", $certificate->getCertificate());
        $this->assertValidCertificate($certificate, $order, ['example.org', 'www.example.org']);
    }

    public function testRejectsChainWithoutIntermediateByDefault(): void
    {
        $this->acme->omitIntermediateFromChain = true;
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $this->expectException(CertificateParsingException::class);
        $this->expectExceptionMessage('set the allow_chain_without_intermediate option');

        $client->getCertificate($order);
    }

    public function testAcceptsChainWithoutIntermediateWhenAllowed(): void
    {
        $this->acme->omitIntermediateFromChain = true;
        $client = $this->createClient(['allow_chain_without_intermediate' => true]);
        $order = $this->createReadyOrder($client);

        $certificate = $client->getCertificate($order);

        self::assertSame(trim($certificate->getCertificate()), $certificate->getCertificate(false));
        self::assertSame('', $certificate->getIntermediate());
        self::assertSame(1, openssl_x509_verify($certificate->getCertificate(false), openssl_pkey_get_public(TestCa::certificate())));
    }

    public function testAsyncFinalizationPollsTheOrderUntilTheCertificateIsIssued(): void
    {
        $this->acme->asyncFinalization = true;
        $this->acme->processingPolls = 2;
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $certificate = $client->getCertificate($order, 5, 0);

        $this->assertValidCertificate($certificate, $order, ['example.org', 'www.example.org']);
        self::assertCount(3, $this->acme->signedRequestsTo($order->getURL()), '2x processing, 1x valid');
    }

    public function testAsyncFinalizationGivesUpAfterMaxAttempts(): void
    {
        $this->acme->asyncFinalization = true;
        $this->acme->processingPolls = 100;
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        try {
            $client->getCertificate($order, 3, 0);
            self::fail('Expected a GenericYaacException');
        } catch (GenericYaacException $exception) {
            self::assertSame(
                'Could not obtain certificate, order ' . $order->getURL() . ' is still processing after 3 attempts',
                $exception->getMessage()
            );
        }

        self::assertCount(3, $this->acme->signedRequestsTo($order->getURL()));
    }

    public function testAsyncFinalizationThrowsTheErrorOfAnInvalidOrder(): void
    {
        $this->acme->asyncFinalization = true;
        $this->acme->processingPolls = 1;
        $this->acme->failIssuance = true;
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        try {
            $client->getCertificate($order, 5, 0);
            self::fail('Expected an OrderFailedException');
        } catch (OrderFailedException $exception) {
            self::assertSame(
                'Could not obtain certificate, order ' . $order->getURL() . ' is invalid: '
                . 'urn:ietf:params:acme:error:serverInternal (Error finalizing order)',
                $exception->getMessage()
            );
            self::assertSame('urn:ietf:params:acme:error:serverInternal', $exception->getType());
            self::assertSame($order->getURL(), $exception->getOrderUrl());
            self::assertSame('invalid', $exception->getOrderData()['status']);
        }

        // 1x processing, 1x invalid, which is final
        self::assertCount(2, $this->acme->signedRequestsTo($order->getURL()));
    }

    public function testAsyncFinalizationRespectsRetryAfterOfEveryPoll(): void
    {
        $this->acme->asyncFinalization = true;
        $this->acme->processingPolls = 1;
        $this->acme->retryAfter = '1';
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $start = microtime(true);
        $client->getCertificate($order, 3, 0);

        // after the finalize response and after the "processing" poll
        self::assertGreaterThanOrEqual(2.0, microtime(true) - $start);
    }

    #[DataProvider('ignoredRetryAfterProvider')]
    public function testAsyncFinalizationDoesNotWaitForUnusableRetryAfter(string $retryAfter, int $respectBelowSeconds): void
    {
        $this->acme->asyncFinalization = true;
        $this->acme->processingPolls = 0;
        $this->acme->retryAfter = $retryAfter;
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $start = microtime(true);
        $client->getCertificate($order, 3, 0, $respectBelowSeconds);

        self::assertLessThan(1.0, microtime(true) - $start);
    }

    public static function ignoredRetryAfterProvider(): array
    {
        return [
            'seconds above the limit are capped' => ['3600', 0],
            'HTTP date in the past' => [gmdate('D, d M Y H:i:s \G\M\T', time() - 3600), 30],
            'unparsable' => ['soon-ish', 30],
            'negative' => ['-5', 30],
        ];
    }

    #[DataProvider('retryAfterProvider')]
    public function testAsyncFinalizationRespectsRetryAfter(string $retryAfter, int $respectBelowSeconds): void
    {
        $this->acme->asyncFinalization = true;
        $this->acme->processingPolls = 0;
        $this->acme->retryAfter = $retryAfter;
        $client = $this->createClient();
        $order = $this->createReadyOrder($client);

        $start = microtime(true);
        $client->getCertificate($order, 3, 0, $respectBelowSeconds);

        self::assertGreaterThanOrEqual(1.0, microtime(true) - $start);
        self::assertLessThan(2.0, microtime(true) - $start);
    }

    public static function retryAfterProvider(): array
    {
        return [
            'seconds' => ['1', 30],
            // data providers run before the tests, so the date must be far enough in the future
            'HTTP date, capped' => [gmdate('D, d M Y H:i:s \G\M\T', time() + 3600), 1],
        ];
    }

    public function testFullHttpValidationFlow(): void
    {
        $client = $this->createClient();
        $order = $client->createOrder(['example.org', 'www.example.org']);

        foreach ($client->authorize($order) as $authorization) {
            $file = $authorization->getFile();
            $this->web->files['http://' . $authorization->getDomain() . '/.well-known/acme-challenge/' . $file->getFilename()] = $file->getContents();

            self::assertTrue($client->selfTest($authorization, TestClient::VALIDATION_HTTP, 1));
            self::assertTrue($client->validate($authorization->getHttpChallenge(), 1));
        }

        self::assertTrue($client->isReady($order));
        $this->assertValidCertificate($client->getCertificate($order), $order, ['example.org', 'www.example.org']);
    }

    private function assertValidCertificate(Certificate $certificate, Order $order, array $domains): void
    {
        $leaf = $certificate->getCertificate(false);
        $parsed = openssl_x509_parse($leaf);

        self::assertTrue(
            openssl_x509_check_private_key($leaf, $certificate->getPrivateKey()),
            'The certificate must belong to the returned private key'
        );
        self::assertSame($domains[0], $parsed['subject']['CN'], 'The first domain is the common name');
        self::assertSame($domains, Der::subjectAltDnsNames($this->toDer($leaf)));
        self::assertSame(1, openssl_x509_verify($leaf, openssl_pkey_get_public(TestCa::certificate())));
        self::assertSame(trim(TestCa::certificate()), $certificate->getIntermediate());
        self::assertSame($parsed['validTo_time_t'], $certificate->getExpiryDate()->getTimestamp());

        // the CSR handed out is the one the CA received
        self::assertSame(
            $this->toDer($certificate->getCsr()),
            $this->toDer($this->acme->order($order->getURL())['csr'])
        );
    }

    private function toDer(string $pem): string
    {
        return base64_decode(preg_replace('/-----[^-]+-----|\s+/', '', $pem));
    }
}
