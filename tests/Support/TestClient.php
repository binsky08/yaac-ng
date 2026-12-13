<?php

namespace binsky\yaac\Tests\Support;

use binsky\yaac\Client;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\HandlerStack;

/**
 * The real Client, with all outgoing HTTP traffic routed to in-process fakes.
 *
 * Each HTTP client is first built by the parent implementation, so its configuration
 * (base URI, timeouts, headers, ...) stays under test; only the transport handler is swapped.
 */
final class TestClient extends Client
{
    public function __construct(array $config, private FakeAcmeServer $acme, private FakeWeb $web)
    {
        parent::__construct($config);
    }

    /**
     * Configuration of the ACME HTTP client as built by the library
     */
    public function acmeHttpConfig(): array
    {
        return $this->getHttpClient()->getConfig();
    }

    protected function getHttpClient(): HttpClient
    {
        if (empty($this->httpClient)) {
            $this->httpClient = $this->withHandler(parent::getHttpClient(), $this->acme);
        }

        return $this->httpClient;
    }

    protected function getSelfTestClient(): HttpClient
    {
        return $this->withHandler(parent::getSelfTestClient(), $this->web);
    }

    protected function getSelfTestDNSClient(): HttpClient
    {
        return $this->withHandler(parent::getSelfTestDNSClient(), $this->web);
    }

    private function withHandler(HttpClient $client, callable $handler): HttpClient
    {
        return new HttpClient(['handler' => HandlerStack::create($handler)] + $client->getConfig());
    }
}
