<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\Client;
use binsky\yaac\Data\Authorization;
use binsky\yaac\Data\Order;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\ChallengeFailedException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Tests\Support\ClientTestCase;
use binsky\yaac\Tests\Support\FakeAcmeServer;
use binsky\yaac\Tests\Support\Fixtures;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Orders, authorizations and challenge validation
 */
final class OrderTest extends ClientTestCase
{
    public function testCreateOrder(): void
    {
        $client = $this->createClient();

        $order = $client->createOrder(['www.example.org', 'example.org']);

        $request = $this->acme->signedRequestsTo(FakeAcmeServer::NEW_ORDER_URL)[0];
        self::assertSame([
            'identifiers' => [
                ['type' => 'dns', 'value' => 'www.example.org'],
                ['type' => 'dns', 'value' => 'example.org'],
            ],
        ], $request['payload']);

        $serverOrder = $this->acme->order($order->getURL());
        self::assertSame(['www.example.org', 'example.org'], $order->getDomains(), 'Domain order must be kept');
        self::assertSame($serverOrder['identifiers'], $order->getIdentifiers());
        self::assertSame('pending', $order->getStatus());
        self::assertSame($serverOrder['authorizations'], $order->getAuthorizationURLs());
        self::assertSame($serverOrder['finalize'], $order->getFinalizeURL());
        self::assertSame(substr($order->getURL(), strrpos($order->getURL(), '/') + 1), $order->getId());
        self::assertSame(gmmktime(12, 0, 0, 1, 1, 2030), $order->getExpiresAt()->getTimestamp());
        self::assertSame('', $order->getCertificate());
    }

    #[DataProvider('invalidDomainsProvider')]
    public function testCreateOrderRejectsInvalidDomainsBeforeSendingAnything(array $domains, string $message): void
    {
        $client = $this->createClient();

        try {
            $client->createOrder($domains);
            self::fail('Expected an InvalidArgumentException');
        } catch (InvalidArgumentException $exception) {
            self::assertStringStartsWith($message, $exception->getMessage());
        }

        self::assertSame([], $this->acme->requests, 'Nothing must be sent, not even the account registration');
    }

    public static function invalidDomainsProvider(): array
    {
        $invalid = 'Invalid domain ';

        return [
            'no domain' => [[], 'At least one domain is required'],
            'line break, injects into the OpenSSL configuration' => [["a.example.org\nb.example.org"], $invalid . '"a.example.org\nb.example.org"'],
            'comma, adds a subjectAltName' => [['a.example.org,DNS:evil.example'], $invalid . '"a.example.org,DNS:evil.example"'],
            'OpenSSL variable' => [['${ENV::HOME}.example.org'], $invalid],
            'invalid UTF-8' => [["\xff.example.org"], $invalid . '"\377.example.org"'],
            'not an A-label' => [['bücher.example'], $invalid],
            'space' => [['www .example.org'], $invalid],
            'empty' => [[''], $invalid],
            'empty label' => [['www..example.org'], $invalid],
            'trailing dot' => [['example.org.'], $invalid],
            'leading hyphen' => [['-www.example.org'], $invalid],
            'wildcard not first' => [['www.*.example.org'], $invalid],
            'two wildcards' => [['*.*.example.org'], $invalid],
            'label too long' => [[str_repeat('a', 64) . '.example.org'], $invalid],
            'name too long' => [[str_repeat(str_repeat('a', 63) . '.', 4) . 'org'], $invalid],
            'one invalid among valid ones' => [['example.org', 'www example.org'], $invalid . '"www example.org"'],
            'no string' => [[42], 'Domains must be strings, got int'],
        ];
    }

    public function testCreateOrderAcceptsValidDomains(): void
    {
        $domains = [
            'example.org',
            '*.example.org',
            'xn--bcher-kva.example',
            'WWW.Example.Org',
            '_acme.example.org',
            str_repeat('a', 63) . '.example.org',
            'localhost',
        ];

        $order = $this->createClient()->createOrder($domains);

        self::assertSame($domains, $order->getDomains());
    }

    public function testCreateOrderRejectsInvalidDatesOfTheAcmeServer(): void
    {
        $this->acme->orderExpires = 'next week';
        $client = $this->createClient();

        $this->expectException(GenericYaacException::class);
        $this->expectExceptionMessage('Invalid date "next week" received from the ACME server');

        $client->createOrder(['example.org']);
    }

    public function testCreateOrderPropagatesAcmeErrors(): void
    {
        $this->acme->rejectedIdentifiers = ['forbidden.example'];
        $client = $this->createClient();

        try {
            $client->createOrder(['example.org', 'forbidden.example']);
            self::fail('Expected an AcmeException');
        } catch (AcmeException $exception) {
            self::assertSame(400, $exception->getResponse()->getStatusCode());
            self::assertStringContainsString(
                'urn:ietf:params:acme:error:rejectedIdentifier',
                (string)$exception->getResponse()->getBody()
            );
            self::assertSame(400, $exception->getStatusCode());
            self::assertSame(400, $exception->getCode());
            self::assertSame('urn:ietf:params:acme:error:rejectedIdentifier', $exception->getType());
            self::assertSame('Policy forbids issuing for forbidden.example', $exception->getDetail());
            self::assertSame(400, $exception->getProblem()['status']);
            self::assertSame(FakeAcmeServer::NEW_ORDER_URL, (string)$exception->getRequest()->getUri());
            self::assertSame(
                'ACME request POST ' . FakeAcmeServer::NEW_ORDER_URL . ' failed with HTTP status 400: '
                . 'urn:ietf:params:acme:error:rejectedIdentifier (Policy forbids issuing for forbidden.example)',
                $exception->getMessage()
            );
        }
    }

    public function testGetOrderByUrl(): void
    {
        $client = $this->createClient();
        $created = $client->createOrder(['www.example.org', 'example.org']);

        $order = $client->getOrder($created->getURL());

        self::assertSame($created->getURL(), $order->getURL());
        self::assertSame(['www.example.org', 'example.org'], $order->getDomains(), 'Domains are taken from the identifiers');
        self::assertSame('pending', $order->getStatus());
        self::assertSame($created->getAuthorizationURLs(), $order->getAuthorizationURLs());
        self::assertSame($created->getFinalizeURL(), $order->getFinalizeURL());
        self::assertNull(
            $this->acme->signedRequestsTo($created->getURL())[0]['payload'],
            'Orders must be fetched with POST-as-GET'
        );
    }

    #[DataProvider('invalidOrderUrlProvider')]
    public function testGetOrderRejectsEverythingButAbsoluteUrls(callable $url): void
    {
        $client = $this->createClient();
        $created = $client->createOrder(['example.org']);
        $requests = count($this->acme->requests);

        try {
            $client->getOrder($url($created));
            self::fail('Expected an InvalidArgumentException');
        } catch (InvalidArgumentException $exception) {
            self::assertStringStartsWith(
                'getOrder() expects the absolute order URL (see Order::getURL()), got "',
                $exception->getMessage()
            );
        }

        self::assertCount($requests, $this->acme->requests, 'No request must be sent');
    }

    public static function invalidOrderUrlProvider(): array
    {
        return [
            'order ID' => [static fn(Order $order) => $order->getId()],
            'empty' => [static fn() => ''],
            'absolute path' => [static fn(Order $order) => parse_url($order->getURL(), PHP_URL_PATH)],
            'without scheme' => [static fn(Order $order) => substr($order->getURL(), strlen('https://'))],
            'other scheme' => [static fn(Order $order) => 'ftp' . substr($order->getURL(), strlen('https'))],
            'without host' => [static fn() => 'https:///acme/order/1/2'],
            'malformed' => [static fn() => 'https://:80'],
        ];
    }

    public function testIsReadyOnceAllAuthorizationsAreValid(): void
    {
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);

        self::assertFalse($client->isReady($order));

        $this->acme->validateAllAuthorizations();

        self::assertTrue($client->isReady($order));
    }

    public function testAuthorizeReturnsOneAuthorizationPerDomain(): void
    {
        $client = $this->createClient();
        $order = $client->createOrder(['www.example.org', 'example.org']);

        $authorizations = $client->authorize($order);

        self::assertCount(2, $authorizations);
        self::assertContainsOnlyInstancesOf(Authorization::class, $authorizations);
        self::assertSame(['www.example.org', 'example.org'], array_map(
            static fn(Authorization $authorization) => $authorization->getDomain(),
            $authorizations
        ));

        foreach ($order->getAuthorizationURLs() as $authorizationUrl) {
            $requests = $this->acme->signedRequestsTo($authorizationUrl);
            self::assertCount(1, $requests);
            self::assertNull($requests[0]['payload'], 'Authorizations must be fetched with POST-as-GET');
        }
    }

    public function testAuthorizationExposesChallengesAndSkipsTokenlessOnes(): void
    {
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);

        $authorization = $client->authorize($order)[0];

        self::assertSame(['http-01', 'dns-01', 'tls-alpn-01'], array_map(
            static fn($challenge) => $challenge->getType(),
            $authorization->getChallenges()
        ), 'Challenges without a token (e.g. dns-persist-01) must be skipped');
        self::assertSame(gmmktime(12, 0, 0, 1, 2, 2030), $authorization->getExpires()->getTimestamp());

        $http = $authorization->getHttpChallenge();
        self::assertSame(Client::VALIDATION_HTTP, $http->getType());
        self::assertSame('pending', $http->getStatus());
        self::assertSame($this->acme->challengeToken('example.org', 'http-01'), $http->getToken());
        self::assertSame($order->getAuthorizationURLs()[0], $http->getAuthorizationURL());
        self::assertStringStartsWith(FakeAcmeServer::BASE . '/acme/chall/', $http->getUrl());

        self::assertSame(Client::VALIDATION_DNS, $authorization->getDnsChallenge()->getType());
    }

    public function testAuthorizationProvidesHttpAndDnsProofsForTheAccountKey(): void
    {
        $client = $this->createClient();
        $authorization = $client->authorize($client->createOrder(['example.org']))[0];

        $file = $authorization->getFile();
        self::assertSame($this->acme->challengeToken('example.org', 'http-01'), $file->getFilename());
        self::assertSame($this->expectedKeyAuthorization('example.org', 'http-01'), $file->getContents());

        $record = $authorization->getTxtRecord();
        self::assertSame('_acme-challenge.example.org', $record->getName());
        self::assertSame(
            Fixtures::base64UrlEncode(hash('sha256', $this->expectedKeyAuthorization('example.org', 'dns-01'), true)),
            $record->getValue()
        );
    }

    public function testAuthorizeWithoutTokenlessChallenges(): void
    {
        $this->acme->includeTokenlessChallenge = false;
        $client = $this->createClient();

        $authorization = $client->authorize($client->createOrder(['example.org']))[0];

        self::assertCount(3, $authorization->getChallenges());
    }

    #[DataProvider('challengeTypeProvider')]
    public function testValidateRespondsToChallengeAndReturnsTrueOnceValid(string $type): void
    {
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);
        $authorization = $client->authorize($order)[0];
        $challenge = $type === Client::VALIDATION_HTTP ? $authorization->getHttpChallenge() : $authorization->getDnsChallenge();

        self::assertTrue($client->validate($challenge));

        $response = $this->acme->signedRequestsTo($challenge->getUrl());
        self::assertCount(1, $response);
        self::assertSame('{}', $response[0]['rawPayload'], 'RFC 8555 requires "{}", without the legacy keyAuthorization');
        self::assertSame('valid', $this->acme->authorization($order->getAuthorizationURLs()[0])['status']);
        self::assertTrue($client->isReady($order));
    }

    public static function challengeTypeProvider(): array
    {
        return [
            'http-01' => [Client::VALIDATION_HTTP],
            'dns-01' => [Client::VALIDATION_DNS],
        ];
    }

    public function testValidatePollsAuthorizationUntilValid(): void
    {
        $this->acme->authorizationPollsUntilValid = 1;
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);
        $challenge = $client->authorize($order)[0]->getHttpChallenge();

        self::assertTrue($client->validate($challenge, 15));

        // 1x authorize() + 2 polls in validate()
        self::assertCount(3, $this->acme->signedRequestsTo($order->getAuthorizationURLs()[0]));
    }

    public function testValidateReturnsFalseWhenNotValidWithinMaxAttempts(): void
    {
        $this->acme->authorizationPollsUntilValid = 5;
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);
        $challenge = $client->authorize($order)[0]->getHttpChallenge();

        self::assertFalse($client->validate($challenge, 1));

        // 1x authorize() + exactly one poll in validate()
        self::assertCount(2, $this->acme->signedRequestsTo($order->getAuthorizationURLs()[0]));
        self::assertFalse($client->isReady($order));
    }

    public function testValidateThrowsTheValidationErrorOnceTheAuthorizationIsInvalid(): void
    {
        $this->acme->failValidation = true;
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);
        $challenge = $client->authorize($order)[0]->getHttpChallenge();
        $detail = 'Invalid response from http://example.org/.well-known/acme-challenge/' . $challenge->getToken() . ': 404';

        try {
            $client->validate($challenge);
            self::fail('Expected a ChallengeFailedException');
        } catch (ChallengeFailedException $exception) {
            self::assertSame(
                'Validation of the http-01 challenge for example.org failed: '
                . 'urn:ietf:params:acme:error:unauthorized (' . $detail . ')',
                $exception->getMessage()
            );
            self::assertSame('urn:ietf:params:acme:error:unauthorized', $exception->getType());
            self::assertSame($detail, $exception->getDetail());
            self::assertSame(403, $exception->getProblem()['status']);
            self::assertSame($challenge, $exception->getChallenge());
            self::assertSame('invalid', $exception->getAuthorizationData()['status']);
        }

        // 1x authorize() + one poll, an invalid authorization is final
        self::assertCount(2, $this->acme->signedRequestsTo($order->getAuthorizationURLs()[0]));
    }

    public function testValidateRespectsRetryAfterBetweenPolls(): void
    {
        $this->acme->authorizationPollsUntilValid = 1;
        $this->acme->authorizationRetryAfter = '0';
        $client = $this->createClient();
        $order = $client->createOrder(['example.org']);
        $challenge = $client->authorize($order)[0]->getHttpChallenge();

        $start = microtime(true);
        // without Retry-After, the client would wait ceil(15 / 2) = 8 seconds between the two polls
        self::assertTrue($client->validate($challenge, 2));

        self::assertLessThan(1.0, microtime(true) - $start);
    }
}
