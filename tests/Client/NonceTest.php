<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Tests\Support\ClientTestCase;
use binsky\yaac\Tests\Support\FakeAcmeServer;

/**
 * Anti-replay nonces (RFC 8555, section 6.5): the fake server rejects every nonce that was not issued or already used
 */
final class NonceTest extends ClientTestCase
{
    public function testUsesTheNonceOfThePreviousResponse(): void
    {
        $client = $this->createClient();
        $client->getCertificate($this->createReadyOrder($client));

        self::assertSame(1, $this->newNonceRequests(), 'Only the first signed request needs a nonce from newNonce');
        // newAccount (twice), newOrder, finalize and the certificate download
        self::assertGreaterThanOrEqual(5, count($this->acme->signedRequests));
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

        $this->createClient();
    }

    private function newNonceRequests(): int
    {
        return count(array_filter(
            $this->acme->requests,
            static fn($request) => (string)$request->getUri() === FakeAcmeServer::NEW_NONCE_URL
        ));
    }
}
