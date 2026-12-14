<?php

namespace binsky\yaac\Internal;

use binsky\yaac\AccountKey\AccountKeyInterface;
use binsky\yaac\Client;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Exceptions\OpensslSignatureGenerationException;
use binsky\yaac\Helper;
use Composer\InstalledVersions;
use DateTime;
use DateTimeZone;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\ClientInterface as GuzzleClientInterface;
use GuzzleHttp\Psr7\HttpFactory;
use League\Flysystem\FilesystemException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * The connection to the ACME server: PSR-18 client, User-Agent, directory, nonces, JWS signing and badNonce retries
 *
 * @internal not covered by the backwards compatibility promise, use the Client
 */
final class AcmeTransport
{
    /**
     * Composer package name, used to determine the version for the User-Agent
     */
    private const PACKAGE_NAME = 'binsky/yaac-ng';

    /**
     * Nonce of the last ACME response, empty if it was used already or the response did not contain one
     */
    private string $nonce = '';
    /**
     * The ACME directory, null until it was fetched on first use
     */
    /** @var array<string, mixed>|null */
    private ?array $directories = null;
    private readonly ClientInterface $httpClient;
    private readonly RequestFactoryInterface $requestFactory;
    private readonly StreamFactoryInterface $streamFactory;

    /**
     * @param string $directoryUrl URL of the ACME directory
     * @param ClientInterface|null $httpClient PSR-18 client for the ACME API, defaults to createDefaultHttpClient()
     * @param RequestFactoryInterface|null $requestFactory defaults to guzzlehttp/psr7
     * @param StreamFactoryInterface|null $streamFactory defaults to guzzlehttp/psr7
     * @param string|null $userAgent product token(s) of the application, sent in front of the User-Agent of the library
     * @param int|float $timeout seconds the default HTTP client waits for a response
     * @param string|null $sourceIp local IP address the default HTTP client binds to
     */
    public function __construct(
        private readonly string $directoryUrl,
        ?ClientInterface $httpClient = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        private readonly ?string $userAgent = null,
        private readonly int|float $timeout = Client::HTTP_TIMEOUT,
        private readonly ?string $sourceIp = null,
    )
    {
        $this->httpClient = $httpClient ?? $this->createDefaultHttpClient();
        $this->requestFactory = $requestFactory ?? new HttpFactory();
        $this->streamFactory = $streamFactory ?? new HttpFactory();
    }

    /**
     * Get the URL of a resource listed in the ACME directory
     *
     * @param string $directory the directory entry, e.g. one of the DIRECTORY_* constants or "revokeCert"
     *
     * @return string
     * @throws GenericYaacException when the directory does not list a URL for the entry
     * @throws AcmeException
     * @throws ClientExceptionInterface
     */
    public function getUrl(string $directory): string
    {
        $directories = $this->getDirectory();
        if (is_string($directories[$directory] ?? null)) {
            return $directories[$directory];
        }

        throw new GenericYaacException('Invalid directory: ' . $directory . ' not listed');
    }

    /**
     * Sign the payload and send it to the ACME API
     *
     * When the server rejects the nonce (badNonce), the request is signed again with the fresh nonce of the error
     * response and retried, up to BAD_NONCE_RETRIES times (RFC 8555, section 6.5).
     *
     * @param string $url
     * @param mixed $payload null for POST-as-GET
     * @param AccountKeyInterface $accountKey
     * @param string|null $kid the account URL, null to sign with the account key (jwk), only for newAccount
     * @return ResponseInterface
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    public function signedRequest(string $url, mixed $payload, AccountKeyInterface $accountKey, ?string $kid): ResponseInterface
    {
        for ($retry = 0; ; $retry++) {
            $jws = $kid === null
                ? $this->signPayloadJWK($payload, $url, $accountKey)
                : $this->signPayloadKid($payload, $url, $accountKey, $kid);
            try {
                return $this->request($url, $jws);
            } catch (AcmeException $exception) {
                if ($retry >= Client::BAD_NONCE_RETRIES || $exception->getType() !== Client::ERROR_BAD_NONCE) {
                    throw $exception;
                }
            }
        }
    }

    /**
     * Returns the number of seconds a "Retry-After" header asks to wait, at most $maxSeconds
     *
     * @return int|null null if the header is missing, invalid or in the past
     */
    public function getRetryAfter(ResponseInterface $response, int $maxSeconds): ?int
    {
        $value = trim($response->getHeaderLine('Retry-After'));

        if (preg_match('/^\d+$/', $value)) {
            $seconds = (int)$value;
        } else {
            // HTTP-date, e.g. "Wed, 21 Oct 2015 07:28:00 GMT" (RFC 9110, section 10.2.3)
            $date = DateTime::createFromFormat('D, d M Y H:i:s \G\M\T', $value, new DateTimeZone('UTC'));
            if ($date === false) {
                return null;
            }
            $seconds = $date->getTimestamp() - time();
        }

        return $seconds < 0 ? null : min($seconds, max(0, $maxSeconds));
    }

    /**
     * Creates the Guzzle client used for the ACME API when no http_client is supplied
     */
    public function createDefaultHttpClient(): ClientInterface
    {
        // without timeouts, an unresponsive ACME server would block the calling process forever
        $config = [
            'timeout' => $this->timeout,
            'connect_timeout' => min(Client::HTTP_CONNECT_TIMEOUT, $this->timeout),
        ];
        $sourceIp = $this->sourceIp;
        if ($sourceIp !== null) {
            // the cURL handler is used if ext-curl is available, otherwise the stream handler
            if (defined('CURLOPT_INTERFACE')) {
                $config['curl'] = [CURLOPT_INTERFACE => $sourceIp];
            }
            $config['stream_context']['socket']['bindto'] = (str_contains($sourceIp, ':') ? '[' . $sourceIp . ']' : $sourceIp) . ':0';
        }
        return new GuzzleClient($config);
    }

    /**
     * Returns the ACME directory, fetching it on first use
     *
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @return array<string, mixed>
     * @throws GenericYaacException when the directory is no JSON object
     */
    private function getDirectory(): array
    {
        if ($this->directories === null) {
            $response = $this->sendAcmeRequest(
                $this->requestFactory->createRequest('GET', $this->directoryUrl)
            );
            $directory = json_decode((string)$response->getBody(), true);
            if (!is_array($directory)) {
                throw new GenericYaacException('Invalid ACME directory received from ' . $this->directoryUrl);
            }
            $this->directories = $directory;
        }

        return $this->directories;
    }

    /**
     * Send a request to the LE API
     *
     * @param string $url
     * @param array<string, string> $payload the JWS
     * @param string $method
     * @return ResponseInterface
     * @throws AcmeException
     * @throws ClientExceptionInterface
     */
    private function request(string $url, array $payload = [], string $method = 'POST'): ResponseInterface
    {
        $request = $this->requestFactory->createRequest($method, $url)
            ->withHeader('Content-Type', 'application/jose+json')
            ->withBody($this->streamFactory->createStream(Helper::jsonEncode($payload)));

        return $this->sendAcmeRequest($request);
    }

    /**
     * Send a request to the ACME API, remembering the nonce of the response
     *
     * @throws AcmeException if the server responds with an error
     * @throws ClientExceptionInterface
     */
    private function sendAcmeRequest(RequestInterface $request): ResponseInterface
    {
        // RFC 8555, section 6.1: ACME clients MUST send a User-Agent
        $request = $request->withHeader('User-Agent', $this->getUserAgent());

        $response = $this->httpClient->sendRequest($request);
        if ($response->hasHeader('Replay-Nonce')) {
            $this->nonce = $response->getHeaderLine('Replay-Nonce');
        }

        if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
            throw new AcmeException($request, $response);
        }

        return $response;
    }

    /**
     * User-Agent of the ACME requests, e.g. "my-app/1.2 yaac-ng/3.0.0 PHP/8.4 GuzzleHttp/7"
     *
     * Starts with the user_agent option, if given, followed by the ACME client and its version and, if known, the HTTP
     * client, as RFC 8555 (section 6.1) recommends. Override it to replace the User-Agent completely.
     */
    private function getUserAgent(): string
    {
        $version = null;
        if (class_exists(InstalledVersions::class) && InstalledVersions::isInstalled(self::PACKAGE_NAME)) {
            $version = InstalledVersions::getPrettyVersion(self::PACKAGE_NAME);
        }

        $userAgent = sprintf('yaac-ng/%s PHP/%d.%d', $version ?? 'unknown', PHP_MAJOR_VERSION, PHP_MINOR_VERSION);
        if ($this->httpClient instanceof GuzzleClientInterface) {
            $userAgent .= ' GuzzleHttp/' . GuzzleClientInterface::MAJOR_VERSION;
        }
        if ($this->userAgent !== null) {
            $userAgent = $this->userAgent . ' ' . $userAgent;
        }

        return $userAgent;
    }

    /**
     * Returns a nonce for the next signed request
     *
     * Uses the nonce of the last ACME response (RFC 8555, section 7.2) and only requests a new one from the newNonce
     * resource if there is none. Every nonce is used only once.
     * Leaves $this->nonce always empty (as it consumes from it).
     *
     * @throws GenericYaacException when the newNonce resource does not return a nonce
     * @throws AcmeException
     * @throws ClientExceptionInterface
     */
    private function getNonce(): string
    {
        if (empty($this->nonce)) {
            // sendAcmeRequest() remembers the Replay-Nonce header
            $this->sendAcmeRequest(
                $this->requestFactory->createRequest('HEAD', $this->getUrl(Client::DIRECTORY_NEW_NONCE))
            );
            if (empty($this->nonce)) {
                throw new GenericYaacException(
                    'No Replay-Nonce received from ' . $this->getUrl(Client::DIRECTORY_NEW_NONCE)
                );
            }
        }

        $nonce = $this->nonce;
        $this->nonce = '';

        return $nonce;
    }

    /**
     * Get JWK envelope
     *
     * @param string $url
     * @return array<string, mixed>
     * @throws FilesystemException|AcmeException|ClientExceptionInterface|OpensslKeyParsingException|GenericYaacException
     */
    private function getJWK(string $url, AccountKeyInterface $accountKey): array
    {
        return [
            'alg' => $accountKey->getAlgorithm(),
            'jwk' => $accountKey->getJwk(),
            'nonce' => $this->getNonce(),
            'url' => $url
        ];
    }

    /**
     * Get KID envelope
     *
     * @param string $url
     * @return array<string, mixed>
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws GenericYaacException
     */
    private function getKID(string $url, AccountKeyInterface $accountKey, string $kid): array
    {
        return [
            "alg" => $accountKey->getAlgorithm(),
            "kid" => $kid,
            "nonce" => $this->getNonce(),
            "url" => $url
        ];
    }

    /**
     * Transform the payload to the JWS format
     *
     * @param mixed $payload
     * @param string $url
     * @return array{protected: string, payload: string, signature: string}
     * @throws FilesystemException|OpensslKeyParsingException|OpensslSignatureGenerationException|AcmeException|ClientExceptionInterface
     */
    private function signPayloadJWK(mixed $payload, string $url, AccountKeyInterface $accountKey): array
    {
        $payload = is_array($payload) ? str_replace('\\/', '/', Helper::jsonEncode($payload)) : '';
        $payload = Helper::toSafeString($payload);
        $protected = Helper::toSafeString(Helper::jsonEncode($this->getJWK($url, $accountKey)));

        $signature = $accountKey->sign($protected . '.' . $payload);

        return [
            'protected' => $protected,
            'payload' => $payload,
            'signature' => Helper::toSafeString($signature),
        ];
    }

    /**
     * Transform the payload to the KID format
     *
     * @param mixed $payload
     * @param string $url
     * @return array{protected: string, payload: string, signature: string}
     * @throws FilesystemException|OpensslKeyParsingException|OpensslSignatureGenerationException|AcmeException|ClientExceptionInterface
     */
    private function signPayloadKid(mixed $payload, string $url, AccountKeyInterface $accountKey, string $kid): array
    {
        // null results in an empty payload (POST-as-GET)
        $payload = is_array($payload) || is_object($payload) ? str_replace('\\/', '/', Helper::jsonEncode($payload)) : '';
        $payload = Helper::toSafeString($payload);
        $protected = Helper::toSafeString(Helper::jsonEncode($this->getKID($url, $accountKey, $kid)));

        $signature = $accountKey->sign($protected . '.' . $payload);

        return [
            'protected' => $protected,
            'payload' => $payload,
            'signature' => Helper::toSafeString($signature),
        ];
    }
}
