<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\AccountKey\AccountKeyInterface;
use binsky\yaac\AccountKey\FilesystemAccountKey;
use binsky\yaac\Tests\Support\ClientTestCase;
use binsky\yaac\Tests\Support\FakeAcmeServer;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\InMemoryAccountKey;
use binsky\yaac\Tests\Support\TestClient;
use LogicException;

/**
 * The account_key option: an own AccountKeyInterface implementation, or a Closure decorating the default one
 */
final class AccountKeyTest extends ClientTestCase
{
    public function testUsesAnOwnAccountKeyWithoutFilesystem(): void
    {
        $key = new InMemoryAccountKey(Fixtures::rsaKey('own'));
        $client = new TestClient([
            'username' => self::USERNAME,
            'baseUriOverride' => FakeAcmeServer::DIRECTORY_URL,
            'key_length' => 2048,
            'account_key' => $key,
        ], $this->acme, $this->web);

        $order = $this->createReadyOrder($client, ['example.org']);
        $client->getCertificate($order);
        $authorization = $client->authorize($order)[0];

        self::assertSame(Fixtures::thumbprintOfKey(Fixtures::rsaKey('own')), $this->acme->accounts()[0]['thumbprint']);
        self::assertSame(count($this->acme->signedRequests), $key->signatures, 'Every request is signed by the own key');
        self::assertStringEndsWith(
            '.' . Fixtures::thumbprintOfKey(Fixtures::rsaKey('own')),
            $authorization->getFile()->getContents(),
            'The key authorizations use the thumbprint of the own key'
        );
    }

    public function testClosureDecoratesTheDefaultAccountKey(): void
    {
        $default = null;
        $decorator = null;
        $client = $this->createClient([
            'account_key' => function (AccountKeyInterface $key) use (&$default, &$decorator) {
                $default = $key;

                return $decorator = new class($key) implements AccountKeyInterface {
                    public int $signatures = 0;

                    public function __construct(private readonly AccountKeyInterface $inner)
                    {
                    }

                    public function getAlgorithm(): string
                    {
                        return $this->inner->getAlgorithm();
                    }

                    public function getJwk(): array
                    {
                        return $this->inner->getJwk();
                    }

                    public function sign(string $data): string
                    {
                        $this->signatures++;

                        return $this->inner->sign($data);
                    }
                };
            },
        ]);
        self::assertNull($default, 'The Closure is only called on first use');

        $client->createOrder(['example.org']);

        self::assertInstanceOf(FilesystemAccountKey::class, $default);
        self::assertSame(self::ACCOUNT_KEY_PATH, $default->getPath());
        self::assertSame(count($this->acme->signedRequests), $decorator->signatures);
        self::assertSame(Fixtures::thumbprintOfKey(Fixtures::rsaKey('account')), $this->acme->accounts()[0]['thumbprint']);
    }

    public function testRejectsAClosureThatReturnsNoAccountKey(): void
    {
        $client = $this->createClient(['account_key' => static fn(AccountKeyInterface $key) => 'not a key']);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage(
            'The account_key Closure must return an implementation of ' . AccountKeyInterface::class
        );

        $client->getAccount();
    }
}
