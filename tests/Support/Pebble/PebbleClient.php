<?php

namespace binsky\yaac\Tests\Support\Pebble;

use binsky\yaac\Client;
use GuzzleHttp\Client as HttpClient;

/**
 * The real Client, adjusted to the Pebble test environment through the PSR-18 client options:
 * - Pebble's TLS certificate is issued by its test CA, whose private key is public, so verification adds nothing
 * - the HTTP self test is sent to pebble-challtestsrv, which answers HTTP-01 requests for every domain
 */
final class PebbleClient extends Client
{
    public function __construct(array $config, string $http01Address)
    {
        parent::__construct($config + [
                'http_client' => new HttpClient(['verify' => false]),
                'self_test_http_client' => new HttpClient([
                    'curl' => [CURLOPT_CONNECT_TO => ['::' . $http01Address]],
                    'verify' => false,
                    'timeout' => 10,
                    'connect_timeout' => 3,
                ]),
            ]);
    }
}
