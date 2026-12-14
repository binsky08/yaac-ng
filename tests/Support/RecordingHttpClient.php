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
     * Every exchange whose response rejected the nonce (badNonce), with the exchange that followed it
     *
     * @return list<array{rejected: array, next: ?array}>
     */
    public function badNonceRejections(): array
    {
        $rejections = [];
        foreach ($this->exchanges as $index => $exchange) {
            $problem = json_decode((string)$exchange['response']->getBody(), true);
            if (($problem['type'] ?? null) === 'urn:ietf:params:acme:error:badNonce') {
                $rejections[] = ['rejected' => $exchange, 'next' => $this->exchanges[$index + 1] ?? null];
            }
        }

        return $rejections;
    }

    /**
     * The decoded protected header of a JWS request
     */
    public static function protectedHeader(RequestInterface $request): array
    {
        $jws = json_decode((string)$request->getBody(), true);

        return json_decode(Fixtures::base64UrlDecode($jws['protected']), true);
    }

    /**
     * The decoded payload of a JWS request, null for POST-as-GET
     */
    public static function payload(RequestInterface $request): ?array
    {
        $jws = json_decode((string)$request->getBody(), true);

        return $jws['payload'] === '' ? null : json_decode(Fixtures::base64UrlDecode($jws['payload']), true);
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
