<?php

namespace binsky\yaac\Tests\Support;

use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Assert;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * In-process ACME (RFC 8555) server, used as PSR-18 client of the library.
 *
 * It strictly validates what the client sends (JWS signature, single-use nonces, "url" header binding,
 * jwk vs. kid usage, POST-as-GET, key authorizations, CSR identifiers). Client side protocol violations
 * fail the running test immediately; simulated server side errors are answered with ACME problem documents.
 *
 * URLs mimic the Let's Encrypt (Boulder) layout.
 */
final class FakeAcmeServer implements ClientInterface
{
    public const BASE = 'https://acme.test';
    public const DIRECTORY_URL = self::BASE . '/directory';
    public const NEW_NONCE_URL = self::BASE . '/acme/new-nonce';
    public const NEW_ACCOUNT_URL = self::BASE . '/acme/new-acct';
    public const NEW_ORDER_URL = self::BASE . '/acme/new-order';

    // --- behaviour switches, tests may change them before talking to the server ---------------------------

    /** the URL the directory is served at (the client derives it from mode / baseUriOverride) */
    public string $directoryUrl = self::DIRECTORY_URL;
    /** @var string[] directory entries to leave out */
    public array $omitFromDirectory = [];
    /** Let's Encrypt stopped sending "createdAt" for accounts, set to a date to include it */
    public ?string $accountCreatedAt = null;
    public string $orderExpires = '2030-01-01T12:00:00Z';
    public string $authorizationExpires = '2030-01-02T12:00:00Z';
    /** add a challenge without token (like dns-persist-01) to every authorization */
    public bool $includeTokenlessChallenge = true;
    /** number of authorization polls, after responding to a challenge, that still report "pending" */
    public int $authorizationPollsUntilValid = 0;
    /** the authorization turns "invalid" instead of "valid", with an error on the challenge */
    public bool $failValidation = false;
    /** Retry-After header value sent with "pending" authorizations, none if null */
    public ?string $authorizationRetryAfter = null;
    /** answer finalize with "processing" instead of directly issuing the certificate */
    public bool $asyncFinalization = false;
    /** number of order polls after an asynchronous finalization that still report "processing" */
    public int $processingPolls = 0;
    /** Retry-After header value sent with "processing" responses */
    public string $retryAfter = '0';
    /** separate the certificates of the chain by an empty line (some CAs do this) */
    public bool $blankLineInChain = false;
    /** line ending of the served chain, RFC 8555 allows CRLF as well */
    public string $chainLineEnding = "\n";
    /** serve only the end-entity certificate, like a CA issuing directly from its root */
    public bool $omitIntermediateFromChain = false;
    /** after an asynchronous finalization, the order turns "invalid" instead of "valid" (CA failed to issue) */
    public bool $failIssuance = false;
    /** send a Replay-Nonce with every response, if false only the newNonce resource does */
    public bool $replayNonceInResponses = true;
    /** the newNonce resource sends a Replay-Nonce */
    public bool $replayNonceFromNewNonce = true;
    /** number of the next signed requests rejected with badNonce, although their nonce is valid (like Pebble does) */
    public int $rejectNonces = 0;
    /** @var string[] identifiers rejected by newOrder */
    public array $rejectedIdentifiers = [];

    // --- recorded traffic -------------------------------------------------------------------------------------

    /** @var RequestInterface[] */
    public array $requests = [];
    /** @var array<int, array{url: string, protected: array, payload: ?array, rawPayload: string}> verified JWS requests */
    public array $signedRequests = [];

    // --- state ----------------------------------------------------------------------------------------------

    /** @var array<string, true> */
    private array $nonces = [];
    /** @var array<string, array> account URL => account */
    private array $accounts = [];
    /** @var array<string, array> order URL => order */
    private array $orders = [];
    /** @var array<string, array> authorization URL => authorization */
    private array $authorizations = [];
    /** @var array<string, string> challenge URL => authorization URL */
    private array $challengeIndex = [];
    /** @var array<string, string> certificate URL => PEM chain */
    private array $certificates = [];
    private int $sequence = 1000;

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;

        return $this->handle($request);
    }

    // --- assertions helpers for tests -------------------------------------------------------------------------

    /** @return array[] */
    public function accounts(): array
    {
        return array_values($this->accounts);
    }

    public function order(string $url): array
    {
        return $this->orders[$url] ?? Assert::fail("Unknown order $url");
    }

    public function authorization(string $url): array
    {
        return $this->authorizations[$url] ?? Assert::fail("Unknown authorization $url");
    }

    /**
     * Token of the challenge of the given type in the authorization for the given domain
     */
    public function challengeToken(string $domain, string $type): string
    {
        foreach ($this->authorizations as $authorization) {
            if ($authorization['identifier']['value'] === $domain) {
                foreach ($authorization['challenges'] as $challenge) {
                    if ($challenge['type'] === $type) {
                        return $challenge['token'];
                    }
                }
            }
        }

        Assert::fail("No $type challenge for $domain");
    }

    /**
     * @return array<int, array{url: string, protected: array, payload: ?array, rawPayload: string}>
     */
    public function signedRequestsTo(string $urlPrefix): array
    {
        return array_values(array_filter(
            $this->signedRequests,
            static fn(array $request) => str_starts_with($request['url'], $urlPrefix)
        ));
    }

    /**
     * Mark all authorizations of all orders as valid, so the orders become "ready"
     */
    public function validateAllAuthorizations(): void
    {
        foreach ($this->authorizations as $url => $authorization) {
            $this->authorizations[$url]['status'] = 'valid';
        }
    }

    // --- routing --------------------------------------------------------------------------------------------

    private function handle(RequestInterface $request): ResponseInterface
    {
        $url = (string)$request->getUri();
        $method = $request->getMethod();

        // RFC 8555, section 6.1, Pebble rejects requests without User-Agent as well
        Assert::assertMatchesRegularExpression(
            '~(^| )yaac-ng/\S+ PHP/\d+\.\d+( |$)~',
            $request->getHeaderLine('User-Agent'),
            'ACME requests must carry the User-Agent of the library'
        );

        if ($url === $this->directoryUrl) {
            Assert::assertSame('GET', $method, 'The directory must be fetched with GET');

            return $this->directory();
        }

        if ($url === self::NEW_NONCE_URL) {
            Assert::assertContains($method, ['HEAD', 'GET'], 'newNonce must be requested with HEAD or GET');

            $headers = ['Cache-Control' => 'no-store'];
            if ($this->replayNonceFromNewNonce) {
                $headers['Replay-Nonce'] = $this->newNonce();
            }

            return new Response($method === 'HEAD' ? 200 : 204, $headers);
        }

        Assert::assertSame('POST', $method, "Unexpected $method request to $url, ACME resources require POST");
        Assert::assertSame(
            'application/jose+json',
            $request->getHeaderLine('Content-Type'),
            'ACME requests must use the application/jose+json content type'
        );

        if ($this->rejectNonces > 0) {
            $this->rejectNonces--;

            return $this->problem(400, 'badNonce', 'JWS has an invalid anti-replay nonce');
        }

        if ($url === self::NEW_ACCOUNT_URL) {
            return $this->newAccount($request);
        }

        [$protected, $payload, $account] = $this->verifyJws($request, false);

        if ($url === self::NEW_ORDER_URL) {
            return $this->newOrder($account, $payload);
        }
        if (isset($this->accounts[$url])) {
            Assert::assertNull($payload, 'Accounts must be fetched with POST-as-GET');
            Assert::assertSame($url, $account['url'], 'Account belongs to another key');

            return $this->acmeJson(200, $this->accountResource($this->accounts[$url]));
        }
        if (isset($this->orders[$url])) {
            return $this->getOrder($url, $account, $payload);
        }
        if (isset($this->authorizations[$url])) {
            return $this->getAuthorization($url, $payload);
        }
        if (isset($this->challengeIndex[$url])) {
            return $this->respondToChallenge($url);
        }
        foreach ($this->orders as $orderUrl => $order) {
            if ($order['finalize'] === $url) {
                return $this->finalize($orderUrl, $payload);
            }
        }
        if (isset($this->certificates[$url])) {
            Assert::assertNull($payload, 'Certificates must be downloaded with POST-as-GET');

            return $this->acmeResponse(200, $this->certificates[$url], [
                'Content-Type' => 'application/pem-certificate-chain',
            ]);
        }

        return $this->problem(404, 'malformed', "No such resource: $url");
    }

    // --- resources ------------------------------------------------------------------------------------------

    private function directory(): ResponseInterface
    {
        $directory = [
            'newNonce' => self::NEW_NONCE_URL,
            'newAccount' => self::NEW_ACCOUNT_URL,
            'newOrder' => self::NEW_ORDER_URL,
            'revokeCert' => self::BASE . '/acme/revoke-cert',
            'keyChange' => self::BASE . '/acme/key-change',
            'meta' => ['termsOfService' => self::BASE . '/tos.pdf'],
        ];
        foreach ($this->omitFromDirectory as $entry) {
            unset($directory[$entry]);
        }

        return new Response(200, ['Content-Type' => 'application/json'], json_encode($directory));
    }

    private function newAccount(RequestInterface $request): ResponseInterface
    {
        [$protected, $payload] = $this->verifyJws($request, true);
        $thumbprint = Jwk::thumbprint($protected['jwk']);

        $existing = null;
        foreach ($this->accounts as $account) {
            if ($account['thumbprint'] === $thumbprint) {
                $existing = $account;
            }
        }

        if (($payload['onlyReturnExisting'] ?? false) === true) {
            if ($existing === null) {
                return $this->problem(400, 'accountDoesNotExist', 'No account exists with the provided key');
            }

            return $this->acmeJson(200, $this->accountResource($existing), ['Location' => $existing['url']]);
        }

        if ($existing !== null) {
            return $this->acmeJson(200, $this->accountResource($existing), ['Location' => $existing['url']]);
        }

        Assert::assertTrue($payload['termsOfServiceAgreed'] ?? false, 'New accounts must agree to the terms of service');
        $url = self::BASE . '/acme/acct/' . $this->nextId();
        $this->accounts[$url] = [
            'url' => $url,
            'thumbprint' => $thumbprint,
            'jwk' => $protected['jwk'],
            'contact' => $payload['contact'] ?? [],
        ];

        return $this->acmeJson(201, $this->accountResource($this->accounts[$url]), ['Location' => $url]);
    }

    private function accountResource(array $account): array
    {
        $resource = ['key' => $account['jwk'], 'contact' => $account['contact'], 'status' => 'valid'];
        if ($this->accountCreatedAt !== null) {
            $resource['createdAt'] = $this->accountCreatedAt;
        }

        return $resource;
    }

    private function newOrder(array $account, ?array $payload): ResponseInterface
    {
        Assert::assertIsArray($payload['identifiers'] ?? null, 'newOrder requires identifiers');

        foreach ($payload['identifiers'] as $identifier) {
            Assert::assertSame('dns', $identifier['type'], 'Only dns identifiers are expected');
            if (in_array($identifier['value'], $this->rejectedIdentifiers, true)) {
                return $this->problem(400, 'rejectedIdentifier', 'Policy forbids issuing for ' . $identifier['value']);
            }
        }

        $accountId = $this->idFromUrl($account['url']);
        $orderId = $this->nextId();
        $orderUrl = self::BASE . "/acme/order/$accountId/$orderId";

        $authorizationUrls = [];
        foreach ($payload['identifiers'] as $identifier) {
            $authorizationUrl = self::BASE . '/acme/authz/' . $this->nextId();
            $challenges = [];
            foreach (['http-01', 'dns-01', 'tls-alpn-01'] as $type) {
                $challengeUrl = self::BASE . '/acme/chall/' . $this->idFromUrl($authorizationUrl) . '/' . $type;
                $challenges[] = [
                    'type' => $type,
                    'url' => $challengeUrl,
                    'status' => 'pending',
                    'token' => Fixtures::base64UrlEncode(random_bytes(32)),
                ];
                $this->challengeIndex[$challengeUrl] = $authorizationUrl;
            }
            if ($this->includeTokenlessChallenge) {
                $challenges[] = [
                    'type' => 'dns-persist-01',
                    'url' => self::BASE . '/acme/chall/' . $this->idFromUrl($authorizationUrl) . '/dns-persist-01',
                    'status' => 'pending',
                    'issuer-domain-names' => ['acme.test'],
                ];
            }
            $this->authorizations[$authorizationUrl] = [
                'identifier' => $identifier,
                'status' => 'pending',
                'expires' => $this->authorizationExpires,
                'challenges' => $challenges,
                'pollsUntilValid' => null,
            ];
            $authorizationUrls[] = $authorizationUrl;
        }

        $this->orders[$orderUrl] = [
            'account' => $account['url'],
            'identifiers' => $payload['identifiers'],
            'authorizations' => $authorizationUrls,
            'finalize' => self::BASE . "/acme/finalize/$accountId/$orderId",
            'finalized' => false,
            'processingPolls' => 0,
            'certificate' => null,
            'csr' => null,
        ];

        return $this->acmeJson(201, $this->orderResource($orderUrl), ['Location' => $orderUrl]);
    }

    private function getOrder(string $url, array $account, ?array $payload): ResponseInterface
    {
        Assert::assertNull($payload, 'Orders must be fetched with POST-as-GET');
        Assert::assertSame($this->orders[$url]['account'], $account['url'], 'Order belongs to another account');

        if ($this->orders[$url]['finalized'] && $this->orders[$url]['processingPolls'] > 0) {
            $this->orders[$url]['processingPolls']--;

            return $this->acmeJson(200, $this->orderResource($url, 'processing'), ['Retry-After' => $this->retryAfter]);
        }

        // the order URL is not repeated in a Location header when fetching an existing order
        return $this->acmeJson(200, $this->orderResource($url));
    }

    private function orderResource(string $url, ?string $status = null): array
    {
        $order = $this->orders[$url];
        $resource = [
            'status' => $status ?? $this->orderStatus($url),
            'expires' => $this->orderExpires,
            'identifiers' => $order['identifiers'],
            'authorizations' => $order['authorizations'],
            'finalize' => $order['finalize'],
        ];
        if ($resource['status'] === 'valid') {
            $resource['certificate'] = $order['certificate'];
        }
        if ($resource['status'] === 'invalid') {
            $resource['error'] = [
                'type' => 'urn:ietf:params:acme:error:serverInternal',
                'detail' => 'Error finalizing order',
                'status' => 500,
            ];
        }

        return $resource;
    }

    private function orderStatus(string $url): string
    {
        $order = $this->orders[$url];
        if ($order['finalized']) {
            if ($order['processingPolls'] > 0) {
                return 'processing';
            }

            return $this->failIssuance ? 'invalid' : 'valid';
        }
        foreach ($order['authorizations'] as $authorizationUrl) {
            if ($this->authorizations[$authorizationUrl]['status'] !== 'valid') {
                return 'pending';
            }
        }

        return 'ready';
    }

    private function getAuthorization(string $url, ?array $payload): ResponseInterface
    {
        Assert::assertNull($payload, 'Authorizations must be fetched with POST-as-GET');

        $authorization = &$this->authorizations[$url];
        if ($authorization['status'] === 'pending' && $authorization['pollsUntilValid'] !== null) {
            if ($authorization['pollsUntilValid'] <= 0) {
                $authorization['status'] = $this->failValidation ? 'invalid' : 'valid';
            } else {
                $authorization['pollsUntilValid']--;
            }
        }

        $resource = $authorization;
        unset($resource['pollsUntilValid']);
        if ($resource['status'] !== 'pending') {
            foreach ($resource['challenges'] as &$challenge) {
                if ($challenge['status'] === 'processing') {
                    $challenge['status'] = $resource['status'];
                    if ($resource['status'] === 'invalid') {
                        $challenge['error'] = [
                            'type' => 'urn:ietf:params:acme:error:unauthorized',
                            'detail' => 'Invalid response from http://' . $resource['identifier']['value']
                                . '/.well-known/acme-challenge/' . $challenge['token'] . ': 404',
                            'status' => 403,
                        ];
                    }
                }
            }
        }

        $headers = [];
        if ($resource['status'] === 'pending' && $this->authorizationRetryAfter !== null) {
            $headers['Retry-After'] = $this->authorizationRetryAfter;
        }

        return $this->acmeJson(200, $resource, $headers);
    }

    private function respondToChallenge(string $url): ResponseInterface
    {
        // like Pebble, reject the legacy "keyAuthorization" field and anything else but "{}"
        Assert::assertSame(
            '{}',
            end($this->signedRequests)['rawPayload'],
            'Responding to a challenge requires the empty JSON object "{}" as payload (RFC 8555, section 7.5.1)'
        );

        $authorization = &$this->authorizations[$this->challengeIndex[$url]];
        foreach ($authorization['challenges'] as &$challenge) {
            if ($challenge['url'] !== $url) {
                continue;
            }
            $challenge['status'] = 'processing';
            $authorization['pollsUntilValid'] = $this->authorizationPollsUntilValid;

            return $this->acmeJson(200, $challenge, ['Link' => '<' . $this->challengeIndex[$url] . '>;rel="up"']);
        }

        Assert::fail("Unknown challenge $url");
    }

    private function finalize(string $orderUrl, ?array $payload): ResponseInterface
    {
        if ($this->orderStatus($orderUrl) !== 'ready') {
            return $this->problem(403, 'orderNotReady', 'Order is not ready for finalization');
        }
        Assert::assertIsString($payload['csr'] ?? null, 'finalize requires a csr');

        $der = Fixtures::base64UrlDecode($payload['csr']);
        $pem = "-----BEGIN CERTIFICATE REQUEST-----\n"
            . chunk_split(base64_encode($der), 64, "\n")
            . "-----END CERTIFICATE REQUEST-----\n";
        if (openssl_csr_get_public_key($pem) === false) {
            return $this->problem(400, 'badCSR', 'Unparsable CSR');
        }

        $order = &$this->orders[$orderUrl];
        $expected = array_column($order['identifiers'], 'value');
        $requested = Der::subjectAltDnsNames($der);
        sort($expected);
        sort($requested);
        if ($expected !== $requested) {
            return $this->problem(400, 'badCSR', 'CSR names do not match the order identifiers');
        }

        $certificateUrl = self::BASE . '/acme/cert/' . $this->nextId();
        $chain = TestCa::issue($pem, array_column($order['identifiers'], 'value'))
            . ($this->blankLineInChain ? "\n" : '')
            . ($this->omitIntermediateFromChain ? '' : TestCa::certificate());
        $this->certificates[$certificateUrl] = str_replace("\n", $this->chainLineEnding, $chain);
        $order['csr'] = $pem;
        $order['finalized'] = true;
        $order['certificate'] = $certificateUrl;
        $order['processingPolls'] = $this->asyncFinalization ? $this->processingPolls : 0;

        if ($this->asyncFinalization) {
            return $this->acmeJson(200, $this->orderResource($orderUrl, 'processing'), [
                'Location' => $orderUrl,
                'Retry-After' => $this->retryAfter,
            ]);
        }

        return $this->acmeJson(200, $this->orderResource($orderUrl), ['Location' => $orderUrl]);
    }

    // --- JWS verification -----------------------------------------------------------------------------------

    /**
     * @return array{0: array, 1: ?array, 2: ?array} protected header, decoded payload (null for POST-as-GET), account
     */
    private function verifyJws(RequestInterface $request, bool $expectJwk): array
    {
        $url = (string)$request->getUri();
        $body = json_decode((string)$request->getBody(), true);
        Assert::assertIsArray($body, "Request body to $url is not a JSON object");
        Assert::assertSame(['payload', 'protected', 'signature'], self::sortedKeys($body), 'Flattened JWS expected');

        $protected = json_decode(Fixtures::base64UrlDecode($body['protected']), true);
        Assert::assertIsArray($protected, 'Protected header is not a JSON object');
        Assert::assertSame('RS256', $protected['alg'] ?? null, 'Unexpected JWS algorithm');
        Assert::assertSame($url, $protected['url'] ?? null, 'The protected "url" must match the request URL');

        $nonce = $protected['nonce'] ?? '';
        Assert::assertArrayHasKey($nonce, $this->nonces, "Nonce '$nonce' was never issued or was already used");
        unset($this->nonces[$nonce]);

        $account = null;
        if ($expectJwk) {
            Assert::assertArrayHasKey('jwk', $protected, "Requests to $url must carry a jwk");
            Assert::assertArrayNotHasKey('kid', $protected, 'jwk and kid are mutually exclusive');
            Assert::assertSame('RSA', $protected['jwk']['kty'] ?? null);
            $publicKey = Jwk::toPem($protected['jwk']);
        } else {
            Assert::assertArrayNotHasKey('jwk', $protected, "Requests to $url must use kid, not jwk");
            $kid = $protected['kid'] ?? '';
            Assert::assertArrayHasKey($kid, $this->accounts, "kid '$kid' is not a known account URL");
            $account = $this->accounts[$kid];
            $publicKey = Jwk::toPem($account['jwk']);
        }

        $verified = openssl_verify(
            $body['protected'] . '.' . $body['payload'],
            Fixtures::base64UrlDecode($body['signature']),
            $publicKey,
            OPENSSL_ALGO_SHA256
        );
        Assert::assertSame(1, $verified, "Invalid JWS signature on request to $url");

        $payload = null;
        if ($body['payload'] !== '') {
            $payload = json_decode(Fixtures::base64UrlDecode($body['payload']), true);
            Assert::assertIsArray($payload, 'Payload is neither empty (POST-as-GET) nor a JSON object');
        }

        $this->signedRequests[] = [
            'url' => $url,
            'protected' => $protected,
            'payload' => $payload,
            'rawPayload' => $body['payload'] === '' ? '' : Fixtures::base64UrlDecode($body['payload']),
        ];

        return [$protected, $payload, $account];
    }

    // --- helpers --------------------------------------------------------------------------------------------

    private function acmeJson(int $status, array $body, array $headers = []): ResponseInterface
    {
        return $this->acmeResponse($status, json_encode($body), $headers + ['Content-Type' => 'application/json']);
    }

    private function acmeResponse(int $status, string $body, array $headers): ResponseInterface
    {
        $headers += ['Link' => '<' . $this->directoryUrl . '>;rel="index"'];
        if ($this->replayNonceInResponses) {
            $headers += ['Replay-Nonce' => $this->newNonce()];
        }

        return new Response($status, $headers, $body);
    }

    private function problem(int $status, string $type, string $detail): ResponseInterface
    {
        return $this->acmeResponse($status, json_encode([
            'type' => 'urn:ietf:params:acme:error:' . $type,
            'detail' => $detail,
            'status' => $status,
        ]), ['Content-Type' => 'application/problem+json']);
    }

    private function newNonce(): string
    {
        $nonce = Fixtures::base64UrlEncode(random_bytes(16));
        $this->nonces[$nonce] = true;

        return $nonce;
    }

    private function nextId(): int
    {
        return ++$this->sequence;
    }

    private function idFromUrl(string $url): string
    {
        return substr($url, strrpos($url, '/') + 1);
    }

    private static function sortedKeys(array $array): array
    {
        $keys = array_keys($array);
        sort($keys);

        return $keys;
    }
}
