<?php

namespace binsky\yaac\Tests\Support;

use binsky\yaac\Data\Order;
use League\Flysystem\Filesystem;
use PHPUnit\Framework\TestCase;

abstract class ClientTestCase extends TestCase
{
    protected const USERNAME = 'test@example.org';
    /** where the account key of USERNAME is stored, changing this breaks existing installations */
    protected const ACCOUNT_KEY_PATH = 'le/test-example-org/account.pem';

    protected FakeAcmeServer $acme;
    protected FakeWeb $web;
    protected Filesystem $filesystem;

    protected function setUp(): void
    {
        $this->acme = new FakeAcmeServer();
        $this->web = new FakeWeb();
        $this->filesystem = Fixtures::memoryFilesystem();
        // pre-seed the account key, generating one per test would be slow
        $this->filesystem->write(self::ACCOUNT_KEY_PATH, Fixtures::rsaKey('account'));
    }

    protected function createClient(array $config = []): TestClient
    {
        return new TestClient($config + [
                'username' => self::USERNAME,
                'fs' => $this->filesystem,
                'baseUriOverride' => FakeAcmeServer::DIRECTORY_URL,
                'key_length' => 2048,
            ], $this->acme, $this->web);
    }

    /**
     * Create an order and let the fake server consider all its authorizations valid
     */
    protected function createReadyOrder(TestClient $client, array $domains = ['example.org', 'www.example.org']): Order
    {
        $order = $client->createOrder($domains);
        $this->acme->validateAllAuthorizations();

        return $order;
    }

    /**
     * Key authorization as defined by RFC 8555, section 8.1, computed independently of the library
     */
    protected function expectedKeyAuthorization(string $domain, string $type): string
    {
        return $this->acme->challengeToken($domain, $type) . '.' . Fixtures::thumbprintOfKey(Fixtures::rsaKey('account'));
    }
}
