<?php

namespace binsky\yaac;

use binsky\yaac\AccountKey\AccountKeyInterface;
use binsky\yaac\AccountKey\FilesystemAccountKey;
use binsky\yaac\Data\Account;
use binsky\yaac\Data\Authorization;
use binsky\yaac\Data\Certificate;
use binsky\yaac\Data\Challenge;
use binsky\yaac\Data\Order;
use binsky\yaac\Exceptions\AcmeException;
use binsky\yaac\Exceptions\CertificateParsingException;
use binsky\yaac\Exceptions\CertificateSigningRequestException;
use binsky\yaac\Exceptions\ChallengeFailedException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Exceptions\OrderFailedException;
use binsky\yaac\Exceptions\OpensslSignatureGenerationException;
use Closure;
use DateTime;
use DateTimeInterface;
use DateTimeZone;
use Composer\InstalledVersions;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\ClientInterface as GuzzleClientInterface;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use InvalidArgumentException;
use League\Flysystem\Filesystem;
use League\Flysystem\FilesystemException;
use LogicException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;

class Client
{
    /**
     * Composer package name, used to determine the version for the User-Agent
     */
    private const PACKAGE_NAME = 'binsky/yaac-ng';

    /**
     * Live url
     */
    const DIRECTORY_LIVE = 'https://acme-v02.api.letsencrypt.org/directory';

    /**
     * Staging url
     */
    const DIRECTORY_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';

    /**
     * Flag for production
     */
    const MODE_LIVE = 'live';

    /**
     * Flag for staging
     */
    const MODE_STAGING = 'staging';

    /**
     * New account directory
     */
    const DIRECTORY_NEW_ACCOUNT = 'newAccount';

    /**
     * Nonce directory
     */
    const DIRECTORY_NEW_NONCE = 'newNonce';

    /**
     * Order certificate directory
     */
    const DIRECTORY_NEW_ORDER = 'newOrder';

    /**
     * Default for the maximum number of seconds to wait for a "Retry-After" header while polling
     */
    const RETRY_AFTER_MAX_SECONDS = 30;

    /**
     * Default for the seconds the default HTTP client waits for an ACME response, including the time to connect,
     * see the http_timeout option
     *
     * Generous, since a CA that finalizes orders synchronously (unusual; may a private one) only responds
     * once the certificate is issued, and a finalization aborted by the client cannot be resumed.
     */
    const HTTP_TIMEOUT = 120;

    /**
     * Seconds the default HTTP client waits for the connection to the ACME server, at most http_timeout
     */
    const HTTP_CONNECT_TIMEOUT = 10;

    /**
     * How often a request rejected because of its nonce is retried with a fresh nonce
     */
    const BAD_NONCE_RETRIES = 3;

    /**
     * ACME error type of a rejected nonce
     */
    const ERROR_BAD_NONCE = 'urn:ietf:params:acme:error:badNonce';

    /**
     * Http validation
     */
    const VALIDATION_HTTP = 'http-01';

    /**
     * DNS validation
     */
    const VALIDATION_DNS = 'dns-01';

    /**
     * Maximum number of redirects the HTTP self-test follows, like Let's Encrypt does
     */
    const SELF_TEST_MAX_REDIRECTS = 10;

    /**
     * Options that take a PSR-18 client or PSR-17 factory, mapped to the interface they must implement
     */
    private const HTTP_OPTIONS = [
        'http_client' => ClientInterface::class,
        'self_test_http_client' => ClientInterface::class,
        'request_factory' => RequestFactoryInterface::class,
        'stream_factory' => StreamFactoryInterface::class,
    ];

    /**
     * Nonce of the last ACME response, empty if it was used already or the response did not contain one
     */
    protected string $nonce = '';
    /**
     * The account, null until it was registered (or looked up) on first use
     */
    protected ?Account $account = null;
    /**
     * The account key, null until it was created on first use
     */
    private ?AccountKeyInterface $accountKey = null;
    /**
     * JWK thumbprint of the account key, null until it was computed on first use
     */
    private ?string $thumbprint = null;
    protected ?Filesystem $filesystem = null;
    /**
     * The ACME directory, null until it was fetched on first use
     */
    protected ?array $directories = null;
    protected array $header = [];
    protected ClientInterface $httpClient;
    protected ClientInterface $selfTestClient;
    protected ClientInterface $selfTestDNSClient;
    protected RequestFactoryInterface $requestFactory;
    protected StreamFactoryInterface $streamFactory;

    /**
     * Client constructor.
     *
     * Only validates the configuration. The ACME directory, the account key and the account are loaded (or created)
     * on first use, call getAccount() to do so explicitly, e.g. to detect connection or account errors early.
     *
     * @param array $config
     *
     * @type string $mode The mode for ACME (production / staging)
     * @type string $baseUriOverride A custom (directory) base URI to use for the ACME API (cannot be supplied when mode is set)
     * @type Filesystem $fs Filesystem for storage of the account key (not needed when an account_key instance is given)
     * @type string $basePath The base path for the filesystem (used to store account information and csr / keys
     * @type AccountKeyInterface|Closure $account_key The account key (defaults to a FilesystemAccountKey in fs), or a
     * Closure that receives the default account key and returns the one to use, e.g. a decorator of it
     * @type string $username The acme username
     * @type string $source_ip The source IP the default Guzzle client binds to (defaults to the OS default),
     * has no effect on a supplied http_client
     * @type string $user_agent Product token(s) of your application, e.g. "my-app/1.2", sent in front of the
     * User-Agent of the library with every ACME request
     * @type int|float $http_timeout Seconds the default Guzzle client waits for an ACME response (defaults to HTTP_TIMEOUT),
     * has no effect on a supplied http_client
     * @type ClientInterface $http_client PSR-18 client for the ACME API (defaults to Guzzle)
     * @type ClientInterface $self_test_http_client PSR-18 client for the HTTP and DNS self-tests (defaults to Guzzle
     * clients with timeouts, ignoring invalid certificates of the HTTP challenge web server)
     * @type RequestFactoryInterface $request_factory PSR-17 request factory (defaults to guzzlehttp/psr7)
     * @type StreamFactoryInterface $stream_factory PSR-17 stream factory (defaults to guzzlehttp/psr7)
     * @type bool $allow_chain_without_intermediate accept certificate chains without intermediate certificate, for
     * private CAs that issue certificates directly from their root (defaults to false)
     *
     * @throws LogicException when the configuration is invalid
     */
    public function __construct(protected array $config = [])
    {
        foreach (self::HTTP_OPTIONS as $option => $interface) {
            if ($this->getOption($option) !== null && !$this->getOption($option) instanceof $interface) {
                throw new LogicException(sprintf('The %s option must implement %s', $option, $interface));
            }
        }

        $userAgent = $this->getOption('user_agent');
        // printable ASCII only, which also prevents injecting further headers
        if ($userAgent !== null && (!is_string($userAgent) || !preg_match('/^[\x21-\x7e]+( [\x21-\x7e]+)*$/', $userAgent))) {
            throw new LogicException(
                'The user_agent option must be a non-empty string of printable ASCII characters, e.g. "my-app/1.2"'
            );
        }

        $timeout = $this->getOption('http_timeout');
        if ($timeout !== null && (!(is_int($timeout) || is_float($timeout)) || $timeout <= 0)) {
            throw new LogicException('The http_timeout option must be a positive number of seconds');
        }

        $accountKey = $this->getOption('account_key');
        if ($accountKey !== null && !$accountKey instanceof AccountKeyInterface && !$accountKey instanceof Closure) {
            throw new LogicException(sprintf(
                'The account_key option must implement %s or be a Closure returning one',
                AccountKeyInterface::class
            ));
        }

        if ($this->getOption('fs', false)) {
            $this->filesystem = $this->getOption('fs');
        } elseif (!$accountKey instanceof AccountKeyInterface) {
            // only the default account key is stored in the filesystem
            throw new LogicException('No filesystem option supplied');
        }

        if ($this->getOption('username', false) === false) {
            throw new LogicException('Username not provided');
        }

        if ($this->getOption('baseUriOverride', false) && $this->getOption('mode', false)) {
            throw new \LogicException('Both baseUri and mode cannot be supplied simultaneously.');
        }
    }

    /**
     * Get an existing order by its URL
     *
     * @param string $url the order URL, as returned by Order::getURL()
     * @return Order
     * @throws InvalidArgumentException when $url is not an absolute HTTP(S) URL, e.g. an order ID
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     * @throws \Exception when DateTime cannot be constructed in \binsky\yaac\Data\Order::__construct
     */
    public function getOrder(string $url): Order
    {
        $scheme = strtolower((string)parse_url($url, PHP_URL_SCHEME));
        if (!in_array($scheme, ['http', 'https'], true) || empty(parse_url($url, PHP_URL_HOST))) {
            throw new InvalidArgumentException(sprintf(
                'getOrder() expects the absolute order URL (see Order::getURL()), got "%s". Order IDs are not'
                . ' supported, since ACME servers do not define how to derive the order URL from them.',
                $url
            ));
        }

        return $this->orderFromRequest($url, null);
    }

    /**
     * Get ready status for order
     *
     * @param Order $order
     * @return bool
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    public function isReady(Order $order): bool
    {
        $order = $this->getOrder($order->getURL());
        return $order->getStatus() == 'ready';
    }

    /**
     * Create a new order
     *
     * @param array $domains
     * @return Order
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     * @throws \Exception when DateTime cannot be constructed in \binsky\yaac\Data\Order::__construct
     */
    public function createOrder(array $domains): Order
    {
        $identifiers = [];
        foreach ($domains as $domain) {
            $identifiers[] =
                [
                    'type' => 'dns',
                    'value' => $domain,
                ];
        }

        $url = $this->getUrl(self::DIRECTORY_NEW_ORDER);

        // keep the domains in the order given by the caller, the first one (up to 64 characters) is used as CSR common name
        return $this->orderFromRequest($url, ['identifiers' => $identifiers], $domains);
    }

    /**
     * Obtain authorizations
     *
     * @param Order $order
     * @return array|Authorization[]
     * @throws FilesystemException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     * @throws \Exception when DateTime cannot be constructed in \binsky\yaac\Data\Authorization::__construct
     */
    public function authorize(Order $order): array
    {
        $authorizations = [];
        foreach ($order->getAuthorizationURLs() as $authorizationURL) {
            $response = $this->signedRequest($authorizationURL, null);
            $data = json_decode((string)$response->getBody(), true);
            $authorization = new Authorization($data['identifier']['value'], $data['expires'], $this->getThumbprint());

            foreach ($data['challenges'] as $challengeData) {
                // challenges without a token (e.g. dns-persist-01) are not supported, skip them
                // instead of failing on the whole authorization
                if (!isset($challengeData['token'])) {
                    continue;
                }
                $challenge = new Challenge(
                    $authorizationURL,
                    $challengeData['type'],
                    $challengeData['status'],
                    $challengeData['url'],
                    $challengeData['token']
                );
                $authorization->addChallenge($challenge);
            }
            $authorizations[] = $authorization;
        }

        return $authorizations;
    }

    /**
     * Run a self-test for the authorization
     * @param Authorization $authorization
     * @param string $type
     * @param int $maxAttempts
     * @return bool
     * @throws ClientExceptionInterface only for the DNS self-test, the HTTP self-test treats errors as failed attempts
     */
    public function selfTest(Authorization $authorization, string $type = self::VALIDATION_HTTP, int $maxAttempts = 15): bool
    {
        if ($type == self::VALIDATION_HTTP) {
            return $this->selfHttpTest($authorization, $maxAttempts);
        } elseif ($type == self::VALIDATION_DNS) {
            return $this->selfDNSTest($authorization, $maxAttempts);
        }
        return false;
    }

    /**
     * Validate a challenge
     *
     * Asks the ACME server to validate the challenge and polls the authorization until it is no longer pending,
     * waiting as long as a "Retry-After" header asks for (at most RETRY_AFTER_MAX_SECONDS) between the attempts.
     *
     * @param Challenge $challenge
     * @param int $maxAttempts number of times the authorization is polled
     * @return bool true when the authorization is valid, false when it is still pending after $maxAttempts
     * @throws ChallengeFailedException when the authorization became invalid (or expired, deactivated, revoked),
     * with the validation error reported by the ACME server
     * @throws FilesystemException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    public function validate(Challenge $challenge, int $maxAttempts = 15): bool
    {
        // RFC 8555, section 7.5.1: an empty JSON object signals that the challenge is ready to be validated.
        // The "keyAuthorization" field of pre-RFC drafts is ignored by Boulder and rejected by Pebble.
        $this->signedRequest($challenge->getUrl(), new \stdClass());

        do {
            $response = $this->signedRequest($challenge->getAuthorizationURL(), null);
            $data = json_decode((string)$response->getBody(), true);
            $status = $data['status'] ?? null;

            if ($status === 'valid') {
                return true;
            }
            // every other status than "pending" is final (RFC 8555, section 7.1.6)
            if ($status !== 'pending') {
                throw new ChallengeFailedException($challenge, is_array($data) ? $data : []);
            }

            if ($maxAttempts > 1) {
                sleep($this->getRetryAfter($response, self::RETRY_AFTER_MAX_SECONDS) ?? (int)ceil(15 / $maxAttempts));
            }
            $maxAttempts--;
        } while ($maxAttempts > 0);

        return false;
    }

    /**
     * Return a certificate
     *
     * The certificate key is independent of the account key: pass your own PEM encoded
     * private key (RSA or EC, e.g. an ECDSA P-384 key) to have it certified. When omitted,
     * a new RSA key of `key_length` bits is generated.
     *
     * @param Order $order
     * @param int $maxAttempts number of times the order is polled while the certificate is processed asynchronously
     * @param int $delay number of seconds to sleep between two polls, if the server sends no "Retry-After" header
     * @param int $respectRetryAfterBelowNSeconds maximum number of seconds to wait for a "Retry-After" header,
     * longer delays are shortened to it
     * @param string|null $privateKey PEM encoded private key to use for the CSR (unencrypted)
     * @return Certificate
     * @throws OrderFailedException when the order became invalid, with the error reported by the ACME server
     * @throws CertificateParsingException
     * @throws CertificateSigningRequestException
     * @throws FilesystemException
     * @throws GenericYaacException when the order is still processing after $maxAttempts
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException also when the supplied private key is not a valid PEM encoded private key
     * @throws OpensslSignatureGenerationException
     */
    public function getCertificate(
        Order   $order,
        int     $maxAttempts = 15,
        int     $delay = 1,
        int     $respectRetryAfterBelowNSeconds = self::RETRY_AFTER_MAX_SECONDS,
        ?string $privateKey = null,
    ): Certificate
    {
        if ($privateKey === null) {
            $privateKey = Helper::getNewKey($this->getOption('key_length', 4096));
        } elseif (
            // openssl also accepts "file://" paths, which would end up as Certificate::getPrivateKey()
            !str_starts_with(ltrim($privateKey), '-----BEGIN ')
            || openssl_pkey_get_private($privateKey) === false
        ) {
            throw new OpensslKeyParsingException('The private key must be an unencrypted PEM encoded private key');
        }
        $csr = Helper::getCsr($order->getDomains(), $privateKey);
        $der = Helper::toDer($csr);

        $response = $this->signedRequest($order->getFinalizeURL(), ['csr' => Helper::toSafeString($der)]);

        $data = json_decode((string)$response->getBody(), true);

        if (!empty($data['certificate'])) {
            $chain = $this->getCertificateChain($data['certificate']);
        } else {
            $chain = $this->doAsyncOrderFinalization(
                $order,
                is_array($data) ? $data : [],
                $response,
                $maxAttempts,
                $delay,
                $respectRetryAfterBelowNSeconds
            );
        }

        return new Certificate(
            $privateKey,
            $csr,
            $chain,
            (bool)$this->getOption('allow_chain_without_intermediate', false)
        );
    }

    /**
     * Asynchronous order finalization for a Let's Encrypt certificate, based on RFC8555.
     * https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2:~:text=%22processing%22:%20The%20certificate%20is%20being%20issued
     *
     * Polls the order while it is "processing". Before each poll, it waits as long as the "Retry-After" header of
     * the previous response asks for (at most $maxRetryAfter seconds), or $delay seconds without such a header.
     *
     * @param Order $order the finalized order
     * @param array $data the decoded order object returned by the finalize request
     * @param ResponseInterface $response the response of the finalize request
     * @return string the certificate chain
     * @throws OrderFailedException when the order became invalid
     * @throws GenericYaacException when the order is still processing after $maxAttempts, or has an unexpected status
     * @throws FilesystemException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    protected function doAsyncOrderFinalization(
        Order             $order,
        array             $data,
        ResponseInterface $response,
        int               $maxAttempts,
        int               $delay,
        int               $maxRetryAfter
    ): string
    {
        for ($attempt = 0; ; $attempt++) {
            $status = $data['status'] ?? null;

            if ($status === 'valid' && !empty($data['certificate'])) {
                return $this->getCertificateChain($data['certificate']);
            }
            if ($status === 'invalid') {
                throw new OrderFailedException($order->getURL(), $data);
            }
            if ($status !== 'processing') {
                throw new GenericYaacException(sprintf(
                    'Could not obtain certificate, order %s has the unexpected status %s',
                    $order->getURL(),
                    is_string($status) ? $status : 'null'
                ));
            }
            if ($attempt >= $maxAttempts) {
                throw new GenericYaacException(sprintf(
                    'Could not obtain certificate, order %s is still processing after %d attempts',
                    $order->getURL(),
                    $maxAttempts
                ));
            }

            sleep($this->getRetryAfter($response, $maxRetryAfter) ?? $delay);

            $response = $this->signedRequest($order->getURL(), null);
            $data = json_decode((string)$response->getBody(), true);
            $data = is_array($data) ? $data : [];
        }
    }

    /**
     * Returns the number of seconds a "Retry-After" header asks to wait, at most $maxSeconds
     *
     * @return int|null null if the header is missing, invalid or in the past
     */
    protected function getRetryAfter(ResponseInterface $response, int $maxSeconds): ?int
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
     * Return the ACME account
     *
     * The first call registers the account, agreeing to the terms of service, or looks up the existing account of the
     * account key, which is generated and stored if there is none yet. Further calls fetch the current account data.
     *
     * @return Account
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    public function getAccount(): Account
    {
        if ($this->account === null) {
            $this->account = $this->registerAccount();
        } else {
            $url = $this->account->getAccountURL();
            $this->account = $this->accountFromResponse($this->signedRequest($url, null), $url);
        }

        return $this->account;
    }

    /**
     * Register the account, or look up the existing account of the account key (RFC 8555, section 7.3)
     *
     * @throws FilesystemException
     * @throws GenericYaacException when the ACME server does not return the account URL
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    protected function registerAccount(): Account
    {
        $response = $this->signedRequest(
            $this->getUrl(self::DIRECTORY_NEW_ACCOUNT),
            [
                'contact' => [
                    'mailto:' . $this->getOption('username'),
                ],
                'termsOfServiceAgreed' => true,
            ],
            true
        );

        $url = $response->getHeaderLine('Location');
        if ($url === '') {
            throw new GenericYaacException('No account URL received from ' . $this->getUrl(self::DIRECTORY_NEW_ACCOUNT));
        }

        return $this->accountFromResponse($response, $url);
    }

    /**
     * Returns the account URL, registering the account on first use
     *
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    protected function getAccountUrl(): string
    {
        $this->account ??= $this->registerAccount();

        return $this->account->getAccountURL();
    }

    /**
     * Returns the account key, created from the account_key option on first use
     *
     * @throws LogicException when an account_key Closure does not return an AccountKeyInterface
     */
    private function getAccountKey(): AccountKeyInterface
    {
        return $this->accountKey ??= $this->resolveComponent(
            'account_key',
            AccountKeyInterface::class,
            fn() => new FilesystemAccountKey(
                $this->filesystem,
                $this->getOption('username'),
                $this->getOption('basePath', 'le'),
                $this->getOption('key_length', 4096)
            )
        );
    }

    /**
     * JWK thumbprint of the account key, part of the key authorizations of the challenges
     *
     * @throws GenericYaacException
     */
    private function getThumbprint(): string
    {
        return $this->thumbprint ??= Helper::getJwkThumbprint($this->getAccountKey()->getJwk());
    }

    /**
     * Resolves a replaceable component from its option
     *
     * The option holds either an instance of the component, or a Closure receiving the default instance and returning
     * the one to use (e.g. a decorator of it). Without the option, the default is used.
     *
     * @template T of object
     * @param string $option
     * @param class-string<T> $interface
     * @param Closure(): T $createDefault
     * @return T
     * @throws LogicException when the Closure does not return an instance of $interface
     */
    private function resolveComponent(string $option, string $interface, Closure $createDefault): object
    {
        $value = $this->getOption($option);
        if ($value instanceof $interface) {
            return $value;
        }
        if (!$value instanceof Closure) {
            return $createDefault();
        }

        $component = $value($createDefault());
        if (!$component instanceof $interface) {
            throw new LogicException(sprintf('The %s Closure must return an implementation of %s', $option, $interface));
        }

        return $component;
    }

    private function accountFromResponse(ResponseInterface $response, string $url): Account
    {
        $data = json_decode((string)$response->getBody(), true);

        // Use the current date and time if 'createdAt' is not set
        $createdAt = $data['createdAt'] ?? (new DateTime())->format(DateTimeInterface::ATOM);
        $date = (new DateTime())->setTimestamp(strtotime($createdAt));

        return new Account($date, ($data['status'] ?? null) === 'valid', $url);
    }

    /**
     * Return certificate chain
     *
     * @param string $certificateUrl
     * @return string
     * @throws FilesystemException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    private function getCertificateChain(string $certificateUrl): string
    {
        $certificateResponse = $this->signedRequest($certificateUrl, null);
        // normalize line endings to LF and remove empty lines between the certificates
        $chain = str_replace(["\r\n", "\r"], "\n", (string)$certificateResponse->getBody());
        return preg_replace('/^[ \t]*\n+/m', '', $chain);
    }

    /**
     * URL of the ACME directory, derived from the mode or baseUriOverride option
     */
    protected function getDirectoryUrl(): string
    {
        return $this->getOption(
            'baseUriOverride',
            ($this->getOption('mode', self::MODE_LIVE) == self::MODE_LIVE) ?
                self::DIRECTORY_LIVE : self::DIRECTORY_STAGING
        );
    }

    /**
     * Returns the PSR-18 client used for the ACME API: the http_client option or a default Guzzle client
     */
    protected function getHttpClient(): ClientInterface
    {
        if (empty($this->httpClient)) {
            $this->httpClient = $this->getOption('http_client') ?? $this->createDefaultHttpClient();
        }
        return $this->httpClient;
    }

    /**
     * Creates the Guzzle client used for the ACME API when no http_client is supplied
     */
    protected function createDefaultHttpClient(): ClientInterface
    {
        // without timeouts, an unresponsive ACME server would block the calling process forever
        $timeout = $this->getOption('http_timeout', self::HTTP_TIMEOUT);
        $config = [
            'timeout' => $timeout,
            'connect_timeout' => min(self::HTTP_CONNECT_TIMEOUT, $timeout),
        ];
        $sourceIp = $this->getOption('source_ip', false);
        if ($sourceIp !== false) {
            // the cURL handler is used if ext-curl is available, otherwise the stream handler
            if (defined('CURLOPT_INTERFACE')) {
                $config['curl'] = [CURLOPT_INTERFACE => $sourceIp];
            }
            $config['stream_context']['socket']['bindto'] = (str_contains($sourceIp, ':') ? '[' . $sourceIp . ']' : $sourceIp) . ':0';
        }
        return new GuzzleClient($config);
    }

    /**
     * Returns the PSR-18 client for the HTTP self-test: the self_test_http_client option or a default Guzzle client
     */
    protected function getSelfTestClient(): ClientInterface
    {
        if (empty($this->selfTestClient)) {
            $this->selfTestClient = $this->getOption('self_test_http_client') ?? new GuzzleClient([
                // like Let's Encrypt, accept any certificate when the challenge URL redirects to HTTPS
                'verify' => false,
                'timeout' => 10,
                'connect_timeout' => 3,
            ]);
        }
        return $this->selfTestClient;
    }

    /**
     * Returns the PSR-18 client for Cloudflare's DNS API: the self_test_http_client option or a default Guzzle client
     */
    protected function getSelfTestDNSClient(): ClientInterface
    {
        if (empty($this->selfTestDNSClient)) {
            $this->selfTestDNSClient = $this->getOption('self_test_http_client') ?? new GuzzleClient([
                'timeout' => 10,
                'connect_timeout' => 10,
            ]);
        }
        return $this->selfTestDNSClient;
    }

    protected function getRequestFactory(): RequestFactoryInterface
    {
        if (empty($this->requestFactory)) {
            $this->requestFactory = $this->getOption('request_factory') ?? new HttpFactory();
        }
        return $this->requestFactory;
    }

    protected function getStreamFactory(): StreamFactoryInterface
    {
        if (empty($this->streamFactory)) {
            $this->streamFactory = $this->getOption('stream_factory') ?? new HttpFactory();
        }
        return $this->streamFactory;
    }

    /**
     * Self HTTP test
     * @param Authorization $authorization
     * @param $maxAttempts
     * @return bool
     */
    protected function selfHttpTest(Authorization $authorization, $maxAttempts): bool
    {
        $url = 'http://' . $authorization->getDomain() . '/.well-known/acme-challenge/' .
            $authorization->getFile()->getFilename();
        do {
            $maxAttempts--;
            try {
                $response = $this->sendSelfTestRequest($this->getRequestFactory()->createRequest('GET', $url));
                $contents = (string)$response->getBody();
                if ($response->getStatusCode() === 200 && $contents == $authorization->getFile()->getContents()) {
                    return true;
                }
            } catch (ClientExceptionInterface $e) {
                // ignore cause the reason could be a not yet fully set-up challenge webserver
            }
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
    protected function sendSelfTestRequest(RequestInterface $request): ResponseInterface
    {
        $redirects = 0;
        while (true) {
            $response = $this->getSelfTestClient()->sendRequest($request);
            if (
                !in_array($response->getStatusCode(), [301, 302, 303, 307, 308], true)
                || $response->getHeaderLine('Location') === ''
                || $redirects++ >= self::SELF_TEST_MAX_REDIRECTS
            ) {
                return $response;
            }

            try {
                $location = UriResolver::resolve($request->getUri(), new Uri($response->getHeaderLine('Location')));
            } catch (\InvalidArgumentException $e) {
                // malformed Location header, Let's Encrypt would not follow it either
                return $response;
            }
            $request = $this->getRequestFactory()->createRequest('GET', $location);
        }
    }

    /**
     * Self DNS test client that uses Cloudflare's DNS API
     * @param Authorization $authorization
     * @param $maxAttempts
     * @return bool
     * @throws ClientExceptionInterface
     */
    protected function selfDNSTest(Authorization $authorization, $maxAttempts): bool
    {
        $url = 'https://cloudflare-dns.com/dns-query?' . http_build_query(
                [
                    'name' => $authorization->getTxtRecord()->getName(),
                    'type' => 'TXT',
                ],
                '',
                '&',
                PHP_QUERY_RFC3986
            );
        do {
            $response = $this->getSelfTestDNSClient()->sendRequest(
                $this->getRequestFactory()
                    ->createRequest('GET', $url)
                    ->withHeader('Accept', 'application/dns-json')
            );
            $data = json_decode((string)$response->getBody(), true);
            if (isset($data['Answer'])) {
                foreach ($data['Answer'] as $result) {
                    if (trim($result['data'], "\"") == $authorization->getTxtRecord()->getValue()) {
                        return true;
                    }
                }
            }
            if ($maxAttempts > 1) {
                sleep(ceil(45 / $maxAttempts));
            }
            $maxAttempts--;
        } while ($maxAttempts > 0);

        return false;
    }

    /**
     * Returns the ACME directory, fetching it on first use
     *
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws GenericYaacException when the directory is no JSON object
     */
    protected function getDirectory(): array
    {
        if ($this->directories === null) {
            $response = $this->sendAcmeRequest(
                $this->getRequestFactory()->createRequest('GET', $this->getDirectoryUrl())
            );
            $directory = json_decode((string)$response->getBody(), true);
            if (!is_array($directory)) {
                throw new GenericYaacException('Invalid ACME directory received from ' . $this->getDirectoryUrl());
            }
            $this->directories = $directory;
        }

        return $this->directories;
    }

    /**
     * Get a defined option
     *
     * @param      $key
     * @param null $default
     *
     * @return mixed|null
     */
    protected function getOption($key, $default = null): mixed
    {
        if (isset($this->config[$key])) {
            return $this->config[$key];
        }

        return $default;
    }

    /**
     * Send a request to the LE API
     *
     * @param string $url
     * @param array $payload
     * @param string $method
     * @return ResponseInterface
     * @throws AcmeException
     * @throws ClientExceptionInterface
     */
    protected function request(string $url, array $payload = [], string $method = 'POST'): ResponseInterface
    {
        $request = $this->getRequestFactory()->createRequest($method, $url)
            ->withHeader('Content-Type', 'application/jose+json')
            ->withBody($this->getStreamFactory()->createStream(json_encode($payload)));

        return $this->sendAcmeRequest($request);
    }

    /**
     * Sign the payload and send it to the ACME API
     *
     * When the server rejects the nonce (badNonce), the request is signed again with the fresh nonce of the error
     * response and retried, up to BAD_NONCE_RETRIES times (RFC 8555, section 6.5).
     *
     * @param string $url
     * @param mixed $payload null for POST-as-GET
     * @param bool $useJwk sign with the account key (jwk) instead of the account URL (kid), only for newAccount
     * @return ResponseInterface
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     */
    protected function signedRequest(string $url, mixed $payload, bool $useJwk = false): ResponseInterface
    {
        for ($retry = 0; ; $retry++) {
            $jws = $useJwk ? $this->signPayloadJWK($payload, $url) : $this->signPayloadKid($payload, $url);
            try {
                return $this->request($url, $jws);
            } catch (AcmeException $exception) {
                if ($retry >= self::BAD_NONCE_RETRIES || $exception->getType() !== self::ERROR_BAD_NONCE) {
                    throw $exception;
                }
            }
        }
    }

    /**
     * Send a request to the ACME API, remembering the nonce of the response
     *
     * @throws AcmeException if the server responds with an error
     * @throws ClientExceptionInterface
     */
    protected function sendAcmeRequest(RequestInterface $request): ResponseInterface
    {
        // RFC 8555, section 6.1: ACME clients MUST send a User-Agent
        $request = $request->withHeader('User-Agent', $this->getUserAgent());

        $response = $this->getHttpClient()->sendRequest($request);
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
    protected function getUserAgent(): string
    {
        $version = null;
        if (class_exists(InstalledVersions::class) && InstalledVersions::isInstalled(self::PACKAGE_NAME)) {
            $version = InstalledVersions::getPrettyVersion(self::PACKAGE_NAME);
        }

        $userAgent = sprintf('yaac-ng/%s PHP/%d.%d', $version ?? 'unknown', PHP_MAJOR_VERSION, PHP_MINOR_VERSION);
        if ($this->getHttpClient() instanceof GuzzleClientInterface) {
            $userAgent .= ' GuzzleHttp/' . GuzzleClientInterface::MAJOR_VERSION;
        }
        if ($this->getOption('user_agent') !== null) {
            $userAgent = $this->getOption('user_agent') . ' ' . $userAgent;
        }

        return $userAgent;
    }

    /**
     * Request an order resource and build an Order object from the response
     *
     * @param string $url the newOrder URL or the URL of an existing order (POST-as-GET)
     * @param array|null $payload payload to sign, null for POST-as-GET
     * @param array|null $domains domains of the order, taken from the response identifiers if omitted
     * @return Order
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     * @throws \Exception when DateTime cannot be constructed in \binsky\yaac\Data\Order::__construct
     */
    protected function orderFromRequest(string $url, ?array $payload, ?array $domains = null): Order
    {
        $response = $this->signedRequest($url, $payload);
        $data = json_decode((string)$response->getBody(), true);

        if ($domains === null) {
            $domains = [];
            foreach ($data['identifiers'] as $identifier) {
                $domains[] = $identifier['value'];
            }
        }

        return new Order(
            $domains,
            // only newOrder responses carry the order URL in the Location header, fetching an existing order does not
            $response->getHeaderLine('Location') ?: $url,
            $data['status'],
            $data['expires'],
            $data['identifiers'],
            $data['authorizations'],
            $data['finalize'],
            // the certificate URL is only present once the order is valid (e.g. after asynchronous finalization)
            $data['certificate'] ?? '',
        );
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
    protected function getNonce(): string
    {
        if (empty($this->nonce)) {
            // sendAcmeRequest() remembers the Replay-Nonce header
            $this->sendAcmeRequest(
                $this->getRequestFactory()->createRequest('HEAD', $this->getUrl(self::DIRECTORY_NEW_NONCE))
            );
            if (empty($this->nonce)) {
                throw new GenericYaacException(
                    'No Replay-Nonce received from ' . $this->getUrl(self::DIRECTORY_NEW_NONCE)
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
     * @param $url
     * @return array
     * @throws FilesystemException|AcmeException|ClientExceptionInterface|OpensslKeyParsingException|GenericYaacException
     */
    protected function getJWK($url): array
    {
        return [
            'alg' => $this->getAccountKey()->getAlgorithm(),
            'jwk' => $this->getAccountKey()->getJwk(),
            'nonce' => $this->getNonce(),
            'url' => $url
        ];
    }

    /**
     * Get KID envelope
     *
     * @param $url
     * @return array
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws GenericYaacException
     */
    protected function getKID($url): array
    {
        return [
            "alg" => $this->getAccountKey()->getAlgorithm(),
            "kid" => $this->getAccountUrl(),
            "nonce" => $this->getNonce(),
            "url" => $url
        ];
    }

    /**
     * Transform the payload to the JWS format
     *
     * @param $payload
     * @param $url
     * @return array
     * @throws FilesystemException|OpensslKeyParsingException|OpensslSignatureGenerationException|AcmeException|ClientExceptionInterface
     */
    protected function signPayloadJWK($payload, $url): array
    {
        $payload = is_array($payload) ? str_replace('\\/', '/', json_encode($payload)) : '';
        $payload = Helper::toSafeString($payload);
        $protected = Helper::toSafeString(json_encode($this->getJWK($url)));

        $signature = $this->getAccountKey()->sign($protected . '.' . $payload);

        return [
            'protected' => $protected,
            'payload' => $payload,
            'signature' => Helper::toSafeString($signature),
        ];
    }

    /**
     * Transform the payload to the KID format
     *
     * @param $payload
     * @param $url
     * @return array
     * @throws FilesystemException|OpensslKeyParsingException|OpensslSignatureGenerationException|AcmeException|ClientExceptionInterface
     */
    protected function signPayloadKid($payload, $url): array
    {
        // null results in an empty payload (POST-as-GET)
        $payload = is_array($payload) || is_object($payload) ? str_replace('\\/', '/', json_encode($payload)) : '';
        $payload = Helper::toSafeString($payload);
        $protected = Helper::toSafeString(json_encode($this->getKID($url)));

        $signature = $this->getAccountKey()->sign($protected . '.' . $payload);

        return [
            'protected' => $protected,
            'payload' => $payload,
            'signature' => Helper::toSafeString($signature),
        ];
    }
}
