<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\Client;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Tests\Support\ClientTestCase;
use binsky\yaac\Tests\Support\FakeAcmeServer;
use binsky\yaac\Tests\Support\TestClient;
use Composer\InstalledVersions;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\ClientInterface as GuzzleClientInterface;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;

/**
 * The HTTP layer: PSR-18 clients and PSR-17 factories, the default Guzzle clients and ACME error handling
 */
final class HttpClientTest extends ClientTestCase
{
    public function testAcmeTrafficGoesThroughTheSuppliedPsr18Client(): void
    {
        $client = $this->createClient();
        $client->createOrder(['example.org']);

        // directory, newNonce, newAccount, newOrder
        self::assertCount(4, $this->acme->requests);
        self::assertSame(FakeAcmeServer::DIRECTORY_URL, (string)$this->acme->requests[0]->getUri());
    }

    public function testSendsTheUserAgentOfTheLibraryWithEveryAcmeRequest(): void
    {
        $client = $this->createClient();
        $client->getCertificate($this->createReadyOrder($client));

        $expected = sprintf(
            'yaac-ng/%s PHP/%d.%d',
            InstalledVersions::getPrettyVersion('binsky/yaac-ng'),
            PHP_MAJOR_VERSION,
            PHP_MINOR_VERSION
        );
        self::assertSame(['GET', 'HEAD', 'POST'], array_values(array_unique(array_map(
            static fn(RequestInterface $request) => $request->getMethod(),
            $this->acme->requests
        ))));
        foreach ($this->acme->requests as $request) {
            self::assertSame($expected, $request->getHeaderLine('User-Agent'), (string)$request->getUri());
        }
    }

    public function testUserAgentOptionIsSentInFrontOfTheUserAgentOfTheLibrary(): void
    {
        $this->createClient(['user_agent' => 'my-app/1.2 (+https://example.org)'])->getAccount();

        self::assertNotEmpty($this->acme->requests);
        foreach ($this->acme->requests as $request) {
            self::assertMatchesRegularExpression(
                '~^my-app/1\.2 \(\+https://example\.org\) yaac-ng/\S+ PHP/\d+\.\d+$~',
                $request->getHeaderLine('User-Agent')
            );
        }
    }

    public function testUserAgentNamesGuzzleWhenTheAcmeClientIsAGuzzleClient(): void
    {
        // a Guzzle client whose handler forwards the requests to the fake ACME server
        $guzzle = new GuzzleClient(['handler' => HandlerStack::create(
            fn(RequestInterface $request) => Create::promiseFor($this->acme->sendRequest($request))
        )]);

        $this->createClient(['http_client' => $guzzle])->getAccount();

        self::assertNotEmpty($this->acme->requests);
        foreach ($this->acme->requests as $request) {
            self::assertStringEndsWith(
                ' GuzzleHttp/' . GuzzleClientInterface::MAJOR_VERSION,
                $request->getHeaderLine('User-Agent'),
                'Guzzle must keep the User-Agent of the library'
            );
        }
    }

    public function testUsesTheSuppliedFactories(): void
    {
        $requestFactory = new class implements RequestFactoryInterface {
            public array $created = [];

            public function createRequest(string $method, $uri): RequestInterface
            {
                $this->created[] = $method . ' ' . $uri;

                return (new HttpFactory())->createRequest($method, $uri)->withHeader('X-Factory', 'custom');
            }
        };
        $streamFactory = new class implements StreamFactoryInterface {
            public int $created = 0;

            public function createStream(string $content = ''): StreamInterface
            {
                $this->created++;

                return (new HttpFactory())->createStream($content);
            }

            public function createStreamFromFile(string $filename, string $mode = 'r'): StreamInterface
            {
                return (new HttpFactory())->createStreamFromFile($filename, $mode);
            }

            public function createStreamFromResource($resource): StreamInterface
            {
                return (new HttpFactory())->createStreamFromResource($resource);
            }
        };

        $this->createClient(['request_factory' => $requestFactory, 'stream_factory' => $streamFactory])->getAccount();

        self::assertSame('GET ' . FakeAcmeServer::DIRECTORY_URL, $requestFactory->created[0]);
        self::assertCount(count($this->acme->requests), $requestFactory->created);
        foreach ($this->acme->requests as $request) {
            self::assertSame('custom', $request->getHeaderLine('X-Factory'));
        }
        self::assertSame(count($this->acme->signedRequests), $streamFactory->created, 'Every JWS body is created by the stream factory');
    }

    #[DataProvider('invalidHttpOptionProvider')]
    public function testRejectsInvalidHttpOptions(string $option, string $interface): void
    {
        try {
            $this->createClient([$option => new \stdClass()]);
            self::fail('Expected a LogicException');
        } catch (\LogicException $exception) {
            self::assertSame("The $option option must implement $interface", $exception->getMessage());
        }

        self::assertSame([], $this->acme->requests);
    }

    public static function invalidHttpOptionProvider(): array
    {
        return [
            'http_client' => ['http_client', ClientInterface::class],
            'self_test_http_client' => ['self_test_http_client', ClientInterface::class],
            'request_factory' => ['request_factory', RequestFactoryInterface::class],
            'stream_factory' => ['stream_factory', StreamFactoryInterface::class],
        ];
    }

    public function testDefaultHttpClientIsGuzzle(): void
    {
        $default = $this->createClient()->defaultHttpClient();

        self::assertInstanceOf(GuzzleClient::class, $default);
        self::assertArrayNotHasKey('curl', $default->getConfig());
        self::assertArrayNotHasKey('stream_context', $default->getConfig());
    }

    public function testDefaultHttpClientHasTimeouts(): void
    {
        $default = $this->createClient()->defaultHttpClient();

        self::assertSame(120, $default->getConfig('timeout'));
        self::assertSame(10, $default->getConfig('connect_timeout'));
    }

    #[DataProvider('httpTimeoutProvider')]
    public function testHttpTimeoutOptionSetsTheTimeoutOfTheDefaultHttpClient(
        int|float $timeout,
        int|float $connectTimeout
    ): void
    {
        $default = $this->createClient(['http_timeout' => $timeout])->defaultHttpClient();

        self::assertSame($timeout, $default->getConfig('timeout'));
        self::assertSame($connectTimeout, $default->getConfig('connect_timeout'));
    }

    public static function httpTimeoutProvider(): array
    {
        return [
            'longer' => [300, 10],
            'fractions of seconds' => [12.5, 10],
            'shorter than the connect timeout' => [5, 5],
        ];
    }

    public function testTimeoutsAreKeptWhenBindingToTheSourceIp(): void
    {
        $default = $this->createClient(['source_ip' => '192.0.2.10', 'http_timeout' => 60])->defaultHttpClient();

        self::assertSame(60, $default->getConfig('timeout'));
        self::assertSame(Client::HTTP_CONNECT_TIMEOUT, $default->getConfig('connect_timeout'));
    }

    #[DataProvider('sourceIpProvider')]
    public function testDefaultHttpClientBindsToTheSourceIp(string $sourceIp, string $bindTo): void
    {
        $default = $this->createClient(['source_ip' => $sourceIp])->defaultHttpClient();

        self::assertInstanceOf(GuzzleClient::class, $default);
        if (defined('CURLOPT_INTERFACE')) {
            self::assertSame([CURLOPT_INTERFACE => $sourceIp], $default->getConfig('curl'));
        }
        self::assertSame(['socket' => ['bindto' => $bindTo]], $default->getConfig('stream_context'));
    }

    public static function sourceIpProvider(): array
    {
        return [
            'IPv4' => ['192.0.2.10', '192.0.2.10:0'],
            'IPv6' => ['2001:db8::10', '[2001:db8::10]:0'],
        ];
    }

    public function testFailingDirectoryRequestRaisesAcmeException(): void
    {
        $server = $this->staticServer(new Response(503, ['Content-Type' => 'text/html'], '<h1>Maintenance</h1>'));

        try {
            $this->createClient(['http_client' => $server])->getAccount();
            self::fail('Expected an AcmeException');
        } catch (AcmeException $exception) {
            self::assertSame(503, $exception->getStatusCode());
            self::assertNull($exception->getType());
            self::assertNull($exception->getProblem());
            self::assertSame(
                'ACME request GET ' . FakeAcmeServer::DIRECTORY_URL . ' failed with HTTP status 503',
                $exception->getMessage()
            );
        }
    }

    public function testInvalidDirectoryRaisesException(): void
    {
        $this->expectException(GenericYaacException::class);
        $this->expectExceptionMessage('Invalid ACME directory received from ' . FakeAcmeServer::DIRECTORY_URL);

        $this->createClient(['http_client' => $this->staticServer(new Response(200, [], 'not json'))])->getAccount();
    }

    public function testTransportErrorsOfTheAcmeClientArePropagated(): void
    {
        $this->expectException(ClientExceptionInterface::class);
        $this->expectExceptionMessage('Connection refused');

        $this->createClient(['http_client' => $this->failingClient()])->getAccount();
    }

    public function testHttpSelfTestTreatsTransportErrorsAsFailedAttempts(): void
    {
        $failing = $this->failingClient();
        $client = $this->createClient(['self_test_http_client' => $failing]);
        $authorization = $client->authorize($client->createOrder(['example.org']))[0];

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_HTTP, 2));
        self::assertSame(2, $failing->calls);
    }

    public function testDnsSelfTestPropagatesTransportErrors(): void
    {
        $client = $this->createClient(['self_test_http_client' => $this->failingClient()]);
        $authorization = $client->authorize($client->createOrder(['example.org']))[0];

        $this->expectException(ClientExceptionInterface::class);

        $client->selfTest($authorization, Client::VALIDATION_DNS, 1);
    }

    /**
     * A PSR-18 client answering the directory request with the given response
     */
    private function staticServer(ResponseInterface $response): ClientInterface
    {
        return new class($response) implements ClientInterface {
            public function __construct(private ResponseInterface $response)
            {
            }

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                return $this->response;
            }
        };
    }

    private function failingClient(): ClientInterface
    {
        return new class implements ClientInterface {
            public int $calls = 0;

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                $this->calls++;

                throw new class('Connection refused') extends \RuntimeException implements ClientExceptionInterface {
                };
            }
        };
    }
}
