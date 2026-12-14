<?php

namespace binsky\yaac\Tests\Support;

use binsky\yaac\Client;
use binsky\yaac\Internal\AcmeTransport;
use Psr\Http\Client\ClientInterface;

/**
 * The real Client, with all outgoing HTTP traffic routed to in-process fakes,
 * which are supplied as PSR-18 clients through the regular configuration options.
 */
final class TestClient extends Client
{
    public function __construct(array $config, FakeAcmeServer $acme, FakeWeb $web)
    {
        parent::__construct($config + [
                'http_client' => $acme,
                'self_test_http_client' => $web,
            ]);
    }

    /**
     * The Guzzle client the library would use for the ACME API without the http_client option
     */
    public function defaultHttpClient(): ClientInterface
    {
        return (new AcmeTransport($this->config))->createDefaultHttpClient();
    }
}
