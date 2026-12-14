<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\Client;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Tests\Support\ClientTestCase;
use binsky\yaac\Tests\Support\FakeAcmeServer;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\Jwk;
use binsky\yaac\Tests\Support\TestClient;
use League\Flysystem\Filesystem;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Client construction: configuration validation, and on first use the ACME directory selection, account key handling
 * and registration
 */
final class ConstructionTest extends ClientTestCase
{
    #[DataProvider('invalidConfigProvider')]
    public function testRejectsInvalidConfiguration(array $config, string $message): void
    {
        try {
            new TestClient($config, $this->acme, $this->web);
            self::fail('Expected a LogicException');
        } catch (LogicException $exception) {
            self::assertSame($message, $exception->getMessage());
        }

        self::assertSame([], $this->acme->requests, 'No request may be sent with an invalid configuration');
    }

    public static function invalidConfigProvider(): array
    {
        $fs = Fixtures::memoryFilesystem();

        return [
            'missing filesystem' => [['username' => self::USERNAME], 'No filesystem option supplied'],
            'missing username' => [['fs' => $fs], 'Username not provided'],
            'mode and baseUriOverride' => [
                [
                    'username' => self::USERNAME,
                    'fs' => $fs,
                    'mode' => Client::MODE_STAGING,
                    'baseUriOverride' => FakeAcmeServer::DIRECTORY_URL,
                ],
                'Both baseUri and mode cannot be supplied simultaneously.',
            ],
            'zero http_timeout' => [
                ['username' => self::USERNAME, 'fs' => $fs, 'http_timeout' => 0],
                'The http_timeout option must be a positive number of seconds',
            ],
            'negative http_timeout' => [
                ['username' => self::USERNAME, 'fs' => $fs, 'http_timeout' => -1.5],
                'The http_timeout option must be a positive number of seconds',
            ],
            'http_timeout as string' => [
                ['username' => self::USERNAME, 'fs' => $fs, 'http_timeout' => '60'],
                'The http_timeout option must be a positive number of seconds',
            ],
            ...self::invalidUserAgents($fs),
            'account_key of the wrong type' => [
                ['username' => self::USERNAME, 'fs' => $fs, 'account_key' => 'account.pem'],
                'The account_key option must implement binsky\yaac\AccountKey\AccountKeyInterface or be a Closure returning one',
            ],
            'self_test of the wrong type' => [
                ['username' => self::USERNAME, 'fs' => $fs, 'self_test' => new \stdClass()],
                'The self_test option must implement binsky\yaac\SelfTest\SelfTestInterface or be a Closure returning one',
            ],
            'account_key Closure without filesystem for the default key' => [
                ['username' => self::USERNAME, 'account_key' => static fn($key) => $key],
                'No filesystem option supplied',
            ],
        ];
    }

    private static function invalidUserAgents(Filesystem $fs): array
    {
        $cases = [
            'empty user_agent' => '',
            'user_agent with header injection' => "my-app/1.2\r\nX-Injected: 1",
            'user_agent with non-ASCII characters' => 'my-äpp/1.2',
            'user_agent with leading space' => ' my-app/1.2',
            'user_agent with double space' => 'my-app/1.2  other/1.0',
            'user_agent as array' => ['my-app/1.2'],
        ];

        return array_map(static fn($userAgent) => [
            ['username' => self::USERNAME, 'fs' => $fs, 'user_agent' => $userAgent],
            'The user_agent option must be a non-empty string of printable ASCII characters, e.g. "my-app/1.2"',
        ], $cases);
    }

    public function testConstructorNeitherSendsRequestsNorTouchesTheFilesystem(): void
    {
        $this->filesystem->delete(self::ACCOUNT_KEY_PATH);

        $this->createClient();

        self::assertSame([], $this->acme->requests);
        self::assertFalse($this->filesystem->has(self::ACCOUNT_KEY_PATH), 'The account key is only generated on first use');
    }

    public function testRegistersTheAccountOnFirstUse(): void
    {
        $client = $this->createClient();

        $client->createOrder(['example.org']);

        self::assertSame(
            [
                'GET ' . FakeAcmeServer::DIRECTORY_URL,
                'HEAD ' . FakeAcmeServer::NEW_NONCE_URL,
                'POST ' . FakeAcmeServer::NEW_ACCOUNT_URL,
                'POST ' . FakeAcmeServer::NEW_ORDER_URL,
            ],
            array_map(static fn($request) => $request->getMethod() . ' ' . $request->getUri(), $this->acme->requests)
        );
    }

    public function testFetchesTheDirectoryAndRegistersTheAccountOnlyOnce(): void
    {
        $client = $this->createClient();

        $client->createOrder(['example.org']);
        $client->createOrder(['example.net']);

        self::assertCount(1, array_filter(
            $this->acme->requests,
            static fn($request) => (string)$request->getUri() === FakeAcmeServer::DIRECTORY_URL
        ));
        self::assertCount(1, $this->acme->signedRequestsTo(FakeAcmeServer::NEW_ACCOUNT_URL));
    }

    #[DataProvider('directoryProvider')]
    public function testSelectsAcmeDirectory(array $config, string $expectedDirectory): void
    {
        $this->acme->directoryUrl = $expectedDirectory;
        $client = new TestClient($config + ['username' => self::USERNAME, 'fs' => $this->filesystem], $this->acme, $this->web);

        $client->getAccount();

        self::assertSame($expectedDirectory, (string)$this->acme->requests[0]->getUri());
        self::assertSame('GET', $this->acme->requests[0]->getMethod());
    }

    public static function directoryProvider(): array
    {
        return [
            'live by default' => [[], 'https://acme-v02.api.letsencrypt.org/directory'],
            'live mode' => [['mode' => Client::MODE_LIVE], Client::DIRECTORY_LIVE],
            'staging mode' => [['mode' => Client::MODE_STAGING], 'https://acme-staging-v02.api.letsencrypt.org/directory'],
            'custom ACME server' => [['baseUriOverride' => 'https://ca.internal/acme/directory'], 'https://ca.internal/acme/directory'],
        ];
    }

    public function testRegistersAccountAndAgreesToTermsOfService(): void
    {
        $this->createClient()->getAccount();

        // one request creates the account (or returns the existing one), agreeing to the ToS
        $requests = $this->acme->signedRequestsTo(FakeAcmeServer::NEW_ACCOUNT_URL);
        self::assertCount(1, $requests);
        self::assertSame(
            ['contact' => ['mailto:' . self::USERNAME], 'termsOfServiceAgreed' => true],
            $requests[0]['payload']
        );
        self::assertArrayHasKey('jwk', $requests[0]['protected'], 'newAccount requests must be signed with the jwk');
        self::assertSame(
            Fixtures::thumbprintOfKey(Fixtures::rsaKey('account')),
            Jwk::thumbprint($requests[0]['protected']['jwk']),
            'The stored account key must be used'
        );

        $accounts = $this->acme->accounts();
        self::assertCount(1, $accounts);
        self::assertSame(['mailto:' . self::USERNAME], $accounts[0]['contact']);
    }

    public function testSubclassesCanExtendTheNewAccountPayload(): void
    {
        $client = new class([
            'username' => self::USERNAME,
            'fs' => $this->filesystem,
            'baseUriOverride' => FakeAcmeServer::DIRECTORY_URL,
            'http_client' => $this->acme,
        ]) extends Client {
            public array $arguments = [];

            protected function getNewAccountPayload(array $accountJwk, string $newAccountUrl): array
            {
                $this->arguments = [$accountJwk, $newAccountUrl];

                // e.g. an External Account Binding (RFC 8555, section 7.3.4)
                return parent::getNewAccountPayload($accountJwk, $newAccountUrl) + ['externalAccountBinding' => ['test']];
            }
        };

        $client->getAccount();

        $payload = $this->acme->signedRequestsTo(FakeAcmeServer::NEW_ACCOUNT_URL)[0]['payload'];
        self::assertSame(
            ['contact' => ['mailto:' . self::USERNAME], 'termsOfServiceAgreed' => true, 'externalAccountBinding' => ['test']],
            $payload
        );
        self::assertSame(Fixtures::thumbprintOfKey(Fixtures::rsaKey('account')), Jwk::thumbprint($client->arguments[0]));
        self::assertSame(FakeAcmeServer::NEW_ACCOUNT_URL, $client->arguments[1]);
    }

    public function testReusesExistingAccount(): void
    {
        $first = $this->createClient()->getAccount();
        $second = $this->createClient()->getAccount();

        self::assertCount(1, $this->acme->accounts());
        self::assertSame($first->getAccountURL(), $second->getAccountURL());
        self::assertSame(Fixtures::rsaKey('account'), $this->filesystem->read(self::ACCOUNT_KEY_PATH));
    }

    public function testGetAccountFetchesTheCurrentAccountDataOnFurtherCalls(): void
    {
        $client = $this->createClient();
        $first = $client->getAccount();

        $second = $client->getAccount();

        self::assertSame($first->getAccountURL(), $second->getAccountURL());
        self::assertTrue($second->isValid());
        self::assertCount(1, $this->acme->signedRequestsTo(FakeAcmeServer::NEW_ACCOUNT_URL));
        $fetches = $this->acme->signedRequestsTo($first->getAccountURL());
        self::assertCount(1, $fetches);
        self::assertNull($fetches[0]['payload'], 'Accounts must be fetched with POST-as-GET');
        self::assertSame($first->getAccountURL(), $fetches[0]['protected']['kid']);
    }

    public function testRejectsAnInvalidAccountKey(): void
    {
        $this->filesystem->write(self::ACCOUNT_KEY_PATH, 'garbage');
        $client = $this->createClient();

        $this->expectException(OpensslKeyParsingException::class);
        $this->expectExceptionMessage('Invalid account key at ' . self::ACCOUNT_KEY_PATH);

        @$client->getAccount();
    }

    public function testGeneratesAndStoresAccountKeyWhenMissing(): void
    {
        $this->filesystem->delete(self::ACCOUNT_KEY_PATH);

        $this->createClient(['key_length' => 3072])->getAccount();

        $key = openssl_pkey_get_private($this->filesystem->read(self::ACCOUNT_KEY_PATH));
        self::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        self::assertSame(OPENSSL_KEYTYPE_RSA, $details['type']);
        self::assertSame(3072, $details['bits'], 'key_length must be honoured for the account key');

        $accounts = $this->acme->accounts();
        self::assertCount(1, $accounts);
        self::assertSame(
            Fixtures::thumbprintOfKey($this->filesystem->read(self::ACCOUNT_KEY_PATH)),
            $accounts[0]['thumbprint']
        );
    }

    /**
     * The storage location must stay stable, otherwise existing installations lose their account
     */
    #[DataProvider('accountKeyPathProvider')]
    public function testStoresAccountKeyPerUser(array $config, string $expectedPath): void
    {
        $this->createClient($config)->getAccount();

        self::assertTrue($this->filesystem->has($expectedPath), "Expected account key at $expectedPath");
    }

    public static function accountKeyPathProvider(): array
    {
        return [
            'default base path' => [['username' => 'Admin.Team+ACME@Example.org'], 'le/admin-team-acme-example-org/account.pem'],
            'custom base path' => [['username' => 'ops@example.org', 'basePath' => 'acme/accounts'], 'acme/accounts/ops-example-org/account.pem'],
        ];
    }

    public function testGetAccountReturnsAccountData(): void
    {
        $this->acme->accountCreatedAt = '2024-05-01T10:00:00Z';
        $client = $this->createClient();

        $account = $client->getAccount();

        $url = $this->acme->accounts()[0]['url'];
        self::assertSame($url, $account->getAccountURL());
        self::assertSame(substr($url, strrpos($url, '/') + 1), $account->getId());
        self::assertTrue($account->isValid());
        self::assertSame(gmmktime(10, 0, 0, 5, 1, 2024), $account->getCreatedAt()->getTimestamp());
    }

    public function testGetAccountFallsBackToNowWithoutCreatedAt(): void
    {
        $client = $this->createClient();

        $account = $client->getAccount();

        self::assertEqualsWithDelta(time(), $account->getCreatedAt()->getTimestamp(), 5);
    }

    public function testGetAccountFallsBackToNowWithInvalidCreatedAt(): void
    {
        $this->acme->accountCreatedAt = 'a while ago';
        $client = $this->createClient();

        $account = $client->getAccount();

        self::assertEqualsWithDelta(time(), $account->getCreatedAt()->getTimestamp(), 5);
        self::assertTrue($account->isValid());
    }

    public function testRequestsAfterRegistrationAreSignedWithKid(): void
    {
        $client = $this->createClient();
        $client->createOrder(['example.org']);

        $accountUrl = $client->getAccount()->getAccountURL();
        $kidRequests = array_filter(
            $this->acme->signedRequests,
            static fn(array $request) => $request['url'] !== FakeAcmeServer::NEW_ACCOUNT_URL
        );
        self::assertNotEmpty($kidRequests);
        foreach ($kidRequests as $request) {
            self::assertSame($accountUrl, $request['protected']['kid']);
        }
    }

    public function testFailsOnIncompleteDirectory(): void
    {
        $this->acme->omitFromDirectory = ['newOrder'];
        $client = $this->createClient();

        $this->expectException(GenericYaacException::class);
        $this->expectExceptionMessage('Invalid directory: newOrder not listed');

        $client->createOrder(['example.org']);
    }

    public function testGetUrlReturnsUrlsFromTheDirectory(): void
    {
        $client = $this->createClient();

        self::assertSame(FakeAcmeServer::NEW_ORDER_URL, $client->getUrl(Client::DIRECTORY_NEW_ORDER));
        self::assertSame(FakeAcmeServer::NEW_NONCE_URL, $client->getUrl(Client::DIRECTORY_NEW_NONCE));
        self::assertSame(FakeAcmeServer::NEW_ACCOUNT_URL, $client->getUrl(Client::DIRECTORY_NEW_ACCOUNT));
    }

    #[DataProvider('unlistedDirectoryProvider')]
    public function testGetUrlRejectsEntriesWithoutUrl(string $directory): void
    {
        $client = $this->createClient();

        $this->expectException(GenericYaacException::class);
        $this->expectExceptionMessage('Invalid directory: ' . $directory . ' not listed');

        $client->getUrl($directory);
    }

    public static function unlistedDirectoryProvider(): array
    {
        return [
            'unknown entry' => ['unknownResource'],
            'meta object' => ['meta'],
        ];
    }
}
