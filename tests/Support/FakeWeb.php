<?php

namespace binsky\yaac\Tests\Support;

use GuzzleHttp\Psr7\Response;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * PSR-18 client simulating the "outside world" used by the self tests:
 * the web servers of the domains (HTTP-01) and Cloudflare's DNS-over-HTTPS JSON API (DNS-01).
 */
final class FakeWeb implements ClientInterface
{
    /** @var array<string, string> absolute URL => body */
    public array $files = [];
    /** @var array<string, string> absolute URL => redirect target */
    public array $redirects = [];
    /** @var array<string, int> absolute URL => status code to serve a file with, default 200 */
    public array $statusCodes = [];
    /** @var array<string, string[]> DNS name => TXT values */
    public array $txtRecords = [];
    /** @var RequestInterface[] */
    public array $requests = [];

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;

        return $this->handle($request);
    }

    private function handle(RequestInterface $request): ResponseInterface
    {
        $uri = $request->getUri();

        if ($uri->getHost() === 'cloudflare-dns.com') {
            return $this->dnsQuery($request);
        }

        $url = (string)$uri;
        if (isset($this->redirects[$url])) {
            return new Response(301, ['Location' => $this->redirects[$url]]);
        }
        if (isset($this->files[$url])) {
            return new Response($this->statusCodes[$url] ?? 200, ['Content-Type' => 'text/plain'], $this->files[$url]);
        }

        return new Response(404, [], 'Not Found');
    }

    private function dnsQuery(RequestInterface $request): ResponseInterface
    {
        if ($request->getUri()->getPath() !== '/dns-query') {
            return new Response(404);
        }
        parse_str($request->getUri()->getQuery(), $query);
        $name = $query['name'] ?? '';

        $response = [
            'Status' => 0,
            'Question' => [['name' => $name, 'type' => 16]],
        ];
        if (($query['type'] ?? '') === 'TXT' && !empty($this->txtRecords[$name])) {
            foreach ($this->txtRecords[$name] as $value) {
                // DoH JSON returns TXT data quoted
                $response['Answer'][] = ['name' => $name, 'type' => 16, 'TTL' => 60, 'data' => '"' . $value . '"'];
            }
        } else {
            $response['Status'] = 3; // NXDOMAIN
        }

        return new Response(200, ['Content-Type' => 'application/dns-json'], json_encode($response));
    }
}
