<?php

namespace binsky\yaac\SelfTest;

use binsky\yaac\Data\Authorization;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Checks whether a challenge is reachable before asking the ACME server to validate it
 *
 * The HTTP self-test fetches the challenge file like Let's Encrypt does, the DNS self-test looks the TXT record up via
 * Cloudflare's DNS-over-HTTPS API. This is the default self-test of the Client, configured by its
 * self_test_http_client and request_factory options.
 */
final class SelfTester implements SelfTestInterface
{
    /**
     * Maximum number of redirects the HTTP self-test follows, like Let's Encrypt does
     */
    const MAX_REDIRECTS = 10;

    private ClientInterface $selfTestClient;
    private ClientInterface $selfTestDNSClient;
    private RequestFactoryInterface $requestFactory;

    /**
     * @param ClientInterface|null $httpClient PSR-18 client for the HTTP and DNS self-tests, defaults to Guzzle clients
     * with timeouts, ignoring invalid certificates of the HTTP challenge web server
     * @param RequestFactoryInterface|null $requestFactory defaults to guzzlehttp/psr7
     */
    public function __construct(?ClientInterface $httpClient = null, ?RequestFactoryInterface $requestFactory = null)
    {
        $this->selfTestClient = $httpClient ?? new GuzzleClient([
            // like Let's Encrypt, accept any certificate when the challenge URL redirects to HTTPS
            'verify' => false,
            'timeout' => 10,
            'connect_timeout' => 3,
        ]);
        $this->selfTestDNSClient = $httpClient ?? new GuzzleClient([
            'timeout' => 10,
            'connect_timeout' => 10,
        ]);
        $this->requestFactory = $requestFactory ?? new HttpFactory();
    }

    /**
     * Self HTTP test
     * @param Authorization $authorization
     * @param $maxAttempts
     * @return bool false as well if the authorization has no HTTP-01 challenge, e.g. for wildcard domains
     */
    public function testHttp(Authorization $authorization, int $maxAttempts): bool
    {
        $file = $authorization->getFile();
        if ($file === null) {
            return false;
        }

        $url = 'http://' . $authorization->getDomain() . '/.well-known/acme-challenge/' .
            $file->getFilename();
        do {
            $maxAttempts--;
            try {
                $response = $this->sendSelfTestRequest($this->requestFactory->createRequest('GET', $url));
                $contents = (string)$response->getBody();
                if ($response->getStatusCode() === 200 && $contents == $file->getContents()) {
                    return true;
                }
            } catch (ClientExceptionInterface $e) {
                // ignore cause the reason could be a not yet fully set-up challenge webserver
            }
        } while ($maxAttempts > 0);

        return false;
    }

    /**
     * Self DNS test client that uses Cloudflare's DNS API
     * @param Authorization $authorization
     * @param $maxAttempts
     * @return bool false as well if the authorization has no DNS-01 challenge
     * @throws ClientExceptionInterface
     */
    public function testDns(Authorization $authorization, int $maxAttempts): bool
    {
        $record = $authorization->getTxtRecord();
        if ($record === null) {
            return false;
        }

        $url = 'https://cloudflare-dns.com/dns-query?' . http_build_query(
                [
                    'name' => $record->getName(),
                    'type' => 'TXT',
                ],
                '',
                '&',
                PHP_QUERY_RFC3986
            );
        do {
            $response = $this->selfTestDNSClient->sendRequest(
                $this->requestFactory
                    ->createRequest('GET', $url)
                    ->withHeader('Accept', 'application/dns-json')
            );
            $data = json_decode((string)$response->getBody(), true);
            if (isset($data['Answer'])) {
                foreach ($data['Answer'] as $result) {
                    if (trim($result['data'], "\"") == $record->getValue()) {
                        return true;
                    }
                }
            }
            if ($maxAttempts > 1) {
                sleep((int)ceil(45 / $maxAttempts));
            }
            $maxAttempts--;
        } while ($maxAttempts > 0);

        return false;
    }

    /**
     * Send a self-test request, following redirects
     *
     * PSR-18 clients do not have to follow redirects (Guzzle does not), the challenge web server may redirect to HTTPS.
     *
     * @throws ClientExceptionInterface
     */
    private function sendSelfTestRequest(RequestInterface $request): ResponseInterface
    {
        $redirects = 0;
        while (true) {
            $response = $this->selfTestClient->sendRequest($request);
            if (
                !in_array($response->getStatusCode(), [301, 302, 303, 307, 308], true)
                || $response->getHeaderLine('Location') === ''
                || $redirects++ >= self::MAX_REDIRECTS
            ) {
                return $response;
            }

            try {
                $location = UriResolver::resolve($request->getUri(), new Uri($response->getHeaderLine('Location')));
            } catch (\InvalidArgumentException $e) {
                // malformed Location header, Let's Encrypt would not follow it either
                return $response;
            }
            $request = $this->requestFactory->createRequest('GET', $location);
        }
    }
}
