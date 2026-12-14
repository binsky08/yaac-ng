<?php

namespace binsky\yaac\Tests\Client;

use binsky\yaac\Client;
use binsky\yaac\Data\Authorization;
use binsky\yaac\Data\Challenge;
use binsky\yaac\SelfTest\SelfTester;
use binsky\yaac\SelfTest\SelfTestInterface;
use binsky\yaac\Tests\Support\ClientTestCase;
use LogicException;

/**
 * Client::selfTest() for HTTP-01 and DNS-01, checked against simulated web servers and Cloudflare's DoH JSON API
 */
final class SelfTestTest extends ClientTestCase
{
    private const DOMAIN = 'example.org';

    public function testHttpSelfTestSucceedsWhenTheFileIsServed(): void
    {
        [$client, $authorization] = $this->authorization();
        $url = $this->challengeFileUrl($authorization);
        $this->web->files[$url] = $authorization->getFile()->getContents();

        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
        self::assertSame($url, (string)$this->web->requests[0]->getUri());
        self::assertSame('GET', $this->web->requests[0]->getMethod());
    }

    public function testHttpIsTheDefaultSelfTest(): void
    {
        [$client, $authorization] = $this->authorization();
        $this->web->files[$this->challengeFileUrl($authorization)] = $authorization->getFile()->getContents();

        self::assertTrue($client->selfTest($authorization));
    }

    public function testHttpSelfTestFollowsRedirects(): void
    {
        [$client, $authorization] = $this->authorization();
        $url = $this->challengeFileUrl($authorization);
        $httpsUrl = str_replace('http://', 'https://', $url);
        $this->web->redirects[$url] = $httpsUrl;
        $this->web->files[$httpsUrl] = $authorization->getFile()->getContents();

        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
    }

    public function testHttpSelfTestFollowsRelativeRedirects(): void
    {
        [$client, $authorization] = $this->authorization();
        $url = $this->challengeFileUrl($authorization);
        $this->web->redirects[$url] = '/challenges/' . $authorization->getFile()->getFilename();
        $this->web->files['http://' . self::DOMAIN . '/challenges/' . $authorization->getFile()->getFilename()] =
            $authorization->getFile()->getContents();

        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
        self::assertCount(2, $this->web->requests);
    }

    public function testHttpSelfTestStopsFollowingRedirectLoops(): void
    {
        [$client, $authorization] = $this->authorization();
        $url = $this->challengeFileUrl($authorization);
        $this->web->redirects[$url] = $url;

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
        self::assertCount(SelfTester::MAX_REDIRECTS + 1, $this->web->requests);
    }

    public function testHttpSelfTestFailsOnMalformedRedirect(): void
    {
        [$client, $authorization] = $this->authorization();
        $this->web->redirects[$this->challengeFileUrl($authorization)] = 'http://:80';

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
        self::assertCount(1, $this->web->requests);
    }

    public function testHttpSelfTestRequiresStatus200(): void
    {
        [$client, $authorization] = $this->authorization();
        $url = $this->challengeFileUrl($authorization);
        $this->web->files[$url] = $authorization->getFile()->getContents();
        $this->web->statusCodes[$url] = 500;

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
    }

    public function testHttpSelfTestFailsOnWrongContents(): void
    {
        [$client, $authorization] = $this->authorization();
        $this->web->files[$this->challengeFileUrl($authorization)] = 'something else';

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_HTTP, 3));
        self::assertCount(3, $this->web->requests, 'Every attempt must be used');
    }

    public function testHttpSelfTestFailsWhenTheFileIsMissing(): void
    {
        [$client, $authorization] = $this->authorization();

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_HTTP, 2));
        self::assertCount(2, $this->web->requests);
    }

    public function testHttpSelfTestStopsAfterTheFirstSuccess(): void
    {
        [$client, $authorization] = $this->authorization();
        $this->web->files[$this->challengeFileUrl($authorization)] = $authorization->getFile()->getContents();

        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_HTTP, 15));
        self::assertCount(1, $this->web->requests);
    }

    public function testDnsSelfTestSucceedsWhenTheTxtRecordExists(): void
    {
        [$client, $authorization] = $this->authorization();
        $record = $authorization->getTxtRecord();
        $this->web->txtRecords[$record->getName()] = ['unrelated', $record->getValue()];

        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_DNS, 1));

        $request = $this->web->requests[0];
        self::assertSame('https', $request->getUri()->getScheme());
        self::assertSame('cloudflare-dns.com', $request->getUri()->getHost());
        self::assertSame('/dns-query', $request->getUri()->getPath());
        parse_str($request->getUri()->getQuery(), $query);
        self::assertSame(['name' => '_acme-challenge.example.org', 'type' => 'TXT'], $query);
        self::assertSame('application/dns-json', $request->getHeaderLine('Accept'));
    }

    public function testDnsSelfTestFailsWithoutMatchingRecord(): void
    {
        [$client, $authorization] = $this->authorization();
        $this->web->txtRecords[$authorization->getTxtRecord()->getName()] = ['unrelated'];

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_DNS, 1));
    }

    public function testDnsSelfTestFailsWhenTheRecordDoesNotExist(): void
    {
        [$client, $authorization] = $this->authorization();

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_DNS, 1));
    }

    public function testUnknownSelfTestTypeFails(): void
    {
        [$client, $authorization] = $this->authorization();

        self::assertFalse($client->selfTest($authorization, 'tls-alpn-01'));
        self::assertSame([], $this->web->requests);
    }

    public function testHttpSelfTestFailsWithoutHttpChallenge(): void
    {
        // like a wildcard authorization, which only offers DNS-01
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', 'digest');
        $authorization->addChallenge(new Challenge('https://acme.test/authz/1', Client::VALIDATION_DNS, 'pending', 'https://acme.test/chall/1', 'token'));

        self::assertFalse($this->createClient()->selfTest($authorization, Client::VALIDATION_HTTP, 3));
        self::assertSame([], $this->web->requests);
    }

    public function testDnsSelfTestFailsWithoutDnsChallenge(): void
    {
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', 'digest');
        $authorization->addChallenge(new Challenge('https://acme.test/authz/1', Client::VALIDATION_HTTP, 'pending', 'https://acme.test/chall/1', 'token'));

        $start = microtime(true);
        self::assertFalse($this->createClient()->selfTest($authorization, Client::VALIDATION_DNS, 3));

        self::assertSame([], $this->web->requests, 'No DNS-over-HTTPS request without a TXT record to look up');
        self::assertLessThan(1.0, microtime(true) - $start, 'No waiting between attempts');
    }

    public function testUsesAnOwnSelfTest(): void
    {
        $selfTest = new class implements SelfTestInterface {
            public array $calls = [];

            public function testHttp(Authorization $authorization, int $maxAttempts): bool
            {
                $this->calls[] = ['http', $authorization->getDomain(), $maxAttempts];

                return false;
            }

            public function testDns(Authorization $authorization, int $maxAttempts): bool
            {
                $this->calls[] = ['dns', $authorization->getDomain(), $maxAttempts];

                return true;
            }
        };
        [$client, $authorization] = $this->authorization(['self_test' => $selfTest]);

        self::assertFalse($client->selfTest($authorization, Client::VALIDATION_HTTP, 3));
        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_DNS, 7));

        self::assertSame([['http', self::DOMAIN, 3], ['dns', self::DOMAIN, 7]], $selfTest->calls);
        self::assertSame([], $this->web->requests, 'The default self-test must not run');
    }

    public function testClosureDecoratesTheDefaultSelfTest(): void
    {
        $default = null;
        [$client, $authorization] = $this->authorization([
            'self_test' => function (SelfTestInterface $selfTest) use (&$default) {
                $default = $selfTest;

                // keeps the HTTP self-test, replaces the DNS self-test, e.g. by an own resolver
                return new class($selfTest) implements SelfTestInterface {
                    public function __construct(private readonly SelfTestInterface $inner)
                    {
                    }

                    public function testHttp(Authorization $authorization, int $maxAttempts): bool
                    {
                        return $this->inner->testHttp($authorization, $maxAttempts);
                    }

                    public function testDns(Authorization $authorization, int $maxAttempts): bool
                    {
                        return true;
                    }
                };
            },
        ]);
        self::assertNull($default, 'The Closure is only called on first use');
        $this->web->files[$this->challengeFileUrl($authorization)] = $authorization->getFile()->getContents();

        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_HTTP, 1));
        self::assertTrue($client->selfTest($authorization, Client::VALIDATION_DNS, 1));

        self::assertInstanceOf(SelfTester::class, $default);
        self::assertCount(1, $this->web->requests, 'Only the HTTP self-test of the default self-test runs');
    }

    public function testRejectsAClosureThatReturnsNoSelfTest(): void
    {
        [$client, $authorization] = $this->authorization(['self_test' => static fn(SelfTestInterface $selfTest) => null]);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The self_test Closure must return an implementation of ' . SelfTestInterface::class);

        $client->selfTest($authorization);
    }

    /**
     * @return array{0: \binsky\yaac\Tests\Support\TestClient, 1: Authorization}
     */
    private function authorization(array $config = []): array
    {
        $client = $this->createClient($config);

        return [$client, $client->authorize($client->createOrder([self::DOMAIN]))[0]];
    }

    private function challengeFileUrl(Authorization $authorization): string
    {
        return 'http://' . $authorization->getDomain() . '/.well-known/acme-challenge/' . $authorization->getFile()->getFilename();
    }
}
