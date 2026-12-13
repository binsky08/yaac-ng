<?php

namespace binsky\yaac\Tests\Support\Pebble;

use GuzzleHttp\Client as HttpClient;

/**
 * Client for the management API of pebble-challtestsrv, which serves the HTTP-01 and DNS-01 responses Pebble validates
 *
 * @see https://github.com/letsencrypt/pebble/tree/main/cmd/pebble-challtestsrv
 */
final class ChallTestSrv
{
    private HttpClient $http;
    /** @var array<int, array{0: string, 1: array}> management calls undoing what was added: [path, body] */
    private array $cleanup = [];

    public function __construct(string $managementUrl)
    {
        $this->http = new HttpClient(['base_uri' => rtrim($managementUrl, '/') . '/', 'timeout' => 5]);
    }

    public function addHttp01(string $token, string $content): void
    {
        $this->post('add-http01', ['token' => $token, 'content' => $content]);
        $this->cleanup[] = ['del-http01', ['token' => $token]];
    }

    public function setTxt(string $name, string $value): void
    {
        $host = rtrim($name, '.') . '.';
        $this->post('set-txt', ['host' => $host, 'value' => $value]);
        $this->cleanup[] = ['clear-txt', ['host' => $host]];
    }

    /**
     * Remove everything this instance added
     */
    public function reset(): void
    {
        foreach ($this->cleanup as [$path, $body]) {
            $this->post($path, $body);
        }
        $this->cleanup = [];
    }

    private function post(string $path, array $body): void
    {
        $this->http->post($path, ['json' => $body]);
    }
}
