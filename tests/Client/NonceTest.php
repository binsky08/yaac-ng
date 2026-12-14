<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\Client;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Tests\Support\AssertsBadNonceRetries;
use binsky\yaac\Tests\Support\ClientTestCase;
use binsky\yaac\Tests\Support\FakeAcmeServer;
use binsky\yaac\Tests\Support\RecordingHttpClient;

/**
 * Anti-replay nonces (RFC 8555, section 6.5): the fake server rejects every nonce that was not issued or already used
 */
final class NonceTest extends ClientTestCase
{
    use AssertsBadNonceRetries;

    public function testUsesTheNonceOfThePreviousResponse(): void
    {
        $client = $this->createClient();
        $client->getCertificate($this->createReadyOrder($client));

        self::assertSame(1, $this->newNonceRequests(), 'Only the first signed request needs a nonce from newNonce');
        // newAccount, newOrder, finalize and the certificate download
        self::assertCount(4, $this->acme->signedRequests);
    }

    public function testRequestsANewNonceWhenTheResponseContainsNone(): void
    {
        $this->acme->replayNonceInResponses = false;
        $client = $this->createClient();
        $client->getCertificate($this->createReadyOrder($client));

        self::assertSame(count($this->acme->signedRequests), $this->newNonceRequests());
    }

    public function testUsesTheNonceOfAnErrorResponse(): void
    {
        $this->acme->rejectedIdentifiers = ['forbidden.example'];
        $client = $this->createClient();
        $client->getAccount();
        $newNonceRequests = $this->newNonceRequests();

        try {
            $client->createOrder(['forbidden.example']);
            self::fail('Expected an AcmeException');
        } catch (AcmeException) {
        }
        $client->createOrder(['example.org']);

        self::assertSame($newNonceRequests, $this->newNonceRequests());
    }

    public function testFailsWhenNewNonceReturnsNoNonce(): void
    {
        $this->acme->replayNonceFromNewNonce = false;

        $this->expectException(GenericYaacException::class);
        $this->expectExceptionMessage('No Replay-Nonce received from ' . FakeAcmeServer::NEW_NONCE_URL);

        $this->createClient()->getAccount();
    }

    public function testRetriesRequestsRejectedWithBadNonce(): void
    {
        $http = new RecordingHttpClient($this->acme);
        $client = $this->createClient(['http_client' => $http]);
        $client->getAccount();
        $newNonceRequests = $this->newNonceRequests();
        $this->acme->rejectNonces = Client::BAD_NONCE_RETRIES;

        $order = $client->createOrder(['example.org']);

        self::assertSame(['example.org'], $order->getDomains());
        self::assertSame(Client::BAD_NONCE_RETRIES + 1, $this->requestsTo(FakeAcmeServer::NEW_ORDER_URL));
        self::assertSame($newNonceRequests, $this->newNonceRequests(), 'The nonce of the badNonce response is used');
        self::assertCount(1, $this->acme->signedRequestsTo(FakeAcmeServer::NEW_ORDER_URL), 'Only one order is created');

        $rejections = $http->badNonceRejections();
        self::assertCount(Client::BAD_NONCE_RETRIES, $rejections);
        foreach ($rejections as ['rejected' => $rejected, 'next' => $retry]) {
            self::assertRetriedWithTheNonceOfTheRejection($rejected, $retry);
        }
    }

    public function testRetriesAccountRequestsSignedWithTheAccountKey(): void
    {
        $this->acme->rejectNonces = 2;

        $client = $this->createClient();

        self::assertTrue($client->getAccount()->isValid());
        // 2x rejected + 1x accepted
        self::assertSame(3, $this->requestsTo(FakeAcmeServer::NEW_ACCOUNT_URL));
    }

    public function testGivesUpAfterTooManyBadNonceErrors(): void
    {
        $client = $this->createClient();
        $client->getAccount();
        $this->acme->rejectNonces = Client::BAD_NONCE_RETRIES + 1;

        try {
            $client->createOrder(['example.org']);
            self::fail('Expected an AcmeException');
        } catch (AcmeException $exception) {
            self::assertSame(Client::ERROR_BAD_NONCE, $exception->getType());
        }

        self::assertSame(Client::BAD_NONCE_RETRIES + 1, $this->requestsTo(FakeAcmeServer::NEW_ORDER_URL));
    }

    public function testDoesNotRetryOtherErrors(): void
    {
        $this->acme->rejectedIdentifiers = ['forbidden.example'];
        $client = $this->createClient();

        try {
            $client->createOrder(['forbidden.example']);
            self::fail('Expected an AcmeException');
        } catch (AcmeException $exception) {
            self::assertSame('urn:ietf:params:acme:error:rejectedIdentifier', $exception->getType());
        }

        self::assertSame(1, $this->requestsTo(FakeAcmeServer::NEW_ORDER_URL));
    }

    private function newNonceRequests(): int
    {
        return $this->requestsTo(FakeAcmeServer::NEW_NONCE_URL);
    }

    private function requestsTo(string $url): int
    {
        return count(array_filter(
            $this->acme->requests,
            static fn($request) => (string)$request->getUri() === $url
        ));
    }
}
