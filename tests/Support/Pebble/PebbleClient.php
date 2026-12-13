<?php

namespace binsky\yaac\Tests\Support\Pebble;

use binsky\yaac\Client;
use GuzzleHttp\Client as HttpClient;

/**
 * The real Client, adjusted to the Pebble test environment:
 * - Pebble's TLS certificate is issued by its test CA, whose private key is public, so verification adds nothing
 * - the HTTP self test is sent to pebble-challtestsrv, which answers HTTP-01 requests for every domain
 */
final class PebbleClient extends Client
{
    public function __construct(array $config, private string $http01Address)
    {
        parent::__construct($config);
    }

    protected function getHttpClient(): HttpClient
    {
        if (empty($this->httpClient)) {
            $this->httpClient = new HttpClient(['verify' => false] + parent::getHttpClient()->getConfig());
        }

        return $this->httpClient;
    }

    protected function getSelfTestClient(): HttpClient
    {
        return new HttpClient(
            ['curl' => [CURLOPT_CONNECT_TO => ['::' . $this->http01Address]]] + parent::getSelfTestClient()->getConfig()
        );
    }
}
