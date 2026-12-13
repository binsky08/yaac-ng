<?php

namespace binsky\yaac\Tests\Support;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * PSR-18 decorator that records every exchange with the time it was sent and answered
 */
final class RecordingHttpClient implements ClientInterface
{
    /** @var list<array{request: RequestInterface, response: ResponseInterface, sentAt: float, receivedAt: float}> */
    public array $exchanges = [];

    public function __construct(private readonly ClientInterface $client)
    {
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $sentAt = microtime(true);
        $response = $this->client->sendRequest($request);
        $this->exchanges[] = [
            'request' => $request,
            'response' => $response,
            'sentAt' => $sentAt,
            'receivedAt' => microtime(true),
        ];

        return $response;
    }

    /**
     * @return list<array{request: RequestInterface, response: ResponseInterface, sentAt: float, receivedAt: float}>
     */
    public function exchangesWith(string $method, string $url): array
    {
        return array_values(array_filter(
            $this->exchanges,
            static fn(array $exchange) => $exchange['request']->getMethod() === $method
                && (string)$exchange['request']->getUri() === $url
        ));
    }
}
