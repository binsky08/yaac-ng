<?php

namespace binsky\yaac\Tests\Support;

use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * PSR-18 client whose every request fails with a network error
 */
final class FailingHttpClient implements ClientInterface
{
    public int $calls = 0;

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->calls++;

        throw new class('Connection refused') extends \RuntimeException implements ClientExceptionInterface {
        };
    }
}
