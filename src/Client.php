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
use binsky\yaac\Internal\AcmeTransport;
use binsky\yaac\SelfTest\SelfTester;
use binsky\yaac\SelfTest\SelfTestInterface;
use Closure;
use DateTime;
use InvalidArgumentException;
use League\Flysystem\Filesystem;
use League\Flysystem\FilesystemException;
use LogicException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;

class Client
{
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
     * Options that take a PSR-18 client or PSR-17 factory, mapped to the interface they must implement
     */
    private const HTTP_OPTIONS = [
        'http_client' => ClientInterface::class,
        'self_test_http_client' => ClientInterface::class,
        'request_factory' => RequestFactoryInterface::class,
        'stream_factory' => StreamFactoryInterface::class,
    ];

    /**
     * Options of replaceable components, mapped to the interface they must implement. Each takes an instance, or a
     * Closure that receives the default instance and returns the one to use.
     */
    private const COMPONENT_OPTIONS = [
        'account_key' => AccountKeyInterface::class,
        'self_test' => SelfTestInterface::class,
    ];

    /**
     * The account, null until it was registered (or looked up) on first use
     */
    private ?Account $account = null;
    /**
     * The account key, null until it was created on first use
     */
    private ?AccountKeyInterface $accountKey = null;
    /**
     * JWK thumbprint of the account key, null until it was computed on first use
     */
    private ?string $thumbprint = null;
    private ?Filesystem $filesystem = null;
    /**
     * The self-test, null until it was created on first use
     */
    private ?SelfTestInterface $selfTester = null;
    /**
     * The connection to the ACME server, null until it was created on first use
     */
    private ?AcmeTransport $transport = null;

    /**
     * Client constructor.
     *
     * Only validates the configuration. The ACME directory, the account key and the account are loaded (or created)
     * on first use, call getAccount() to do so explicitly, e.g. to detect connection or account errors early.
     *
     * @param array<string, mixed> $config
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
     * clients with timeouts, ignoring invalid certificates of the HTTP challenge web server), has no effect on a
     * supplied self_test instance
     * @type SelfTestInterface|Closure $self_test The self-test of selfTest() (defaults to a SelfTester), or a Closure that
     * receives the default self-test and returns the one to use, e.g. a decorator of it
     * @type RequestFactoryInterface $request_factory PSR-17 request factory (defaults to guzzlehttp/psr7)
     * @type StreamFactoryInterface $stream_factory PSR-17 stream factory (defaults to guzzlehttp/psr7)
     * @type bool $allow_chain_without_intermediate accept certificate chains without intermediate certificate, for
     * private CAs that issue certificates directly from their root (defaults to false)
     *
     * @throws LogicException when the configuration is invalid
     */
    public function __construct(private readonly array $config = [])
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

        foreach (self::COMPONENT_OPTIONS as $option => $interface) {
            $component = $this->getOption($option);
            if ($component !== null && !$component instanceof $interface && !$component instanceof Closure) {
                throw new LogicException(
                    sprintf('The %s option must implement %s or be a Closure returning one', $option, $interface)
                );
            }
        }

        if ($this->getOption('fs', false)) {
            $this->filesystem = $this->getOption('fs');
        } elseif (!$this->getOption('account_key') instanceof AccountKeyInterface) {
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
     * @throws GenericYaacException also when the order contains an invalid date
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
     * @param string[] $domains the domains of the certificate, the first one is used as common name if possible
     * @return Order
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     * @throws GenericYaacException also when the order contains an invalid date
     * @throws InvalidArgumentException for an empty list or an invalid domain, see Helper::validateDomains()
     */
    public function createOrder(array $domains): Order
    {
        // before anything is sent, the domains end up in the requests and the CSR
        Helper::validateDomains($domains);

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
     * @throws GenericYaacException also when the authorization contains an invalid date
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
     * Run a self-test for the authorization, with the self-test of the self_test option
     * @param Authorization $authorization
     * @param string $type
     * @param int $maxAttempts
     * @return bool
     * @throws ClientExceptionInterface only for the DNS self-test of the default SelfTester, its HTTP self-test treats
     * errors as failed attempts
     * @throws LogicException when a self_test Closure does not return a SelfTestInterface
     */
    public function selfTest(Authorization $authorization, string $type = self::VALIDATION_HTTP, int $maxAttempts = 15): bool
    {
        if ($type == self::VALIDATION_HTTP) {
            return $this->getSelfTester()->testHttp($authorization, $maxAttempts);
        } elseif ($type == self::VALIDATION_DNS) {
            return $this->getSelfTester()->testDns($authorization, $maxAttempts);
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
                sleep($this->getTransport()->getRetryAfter($response, self::RETRY_AFTER_MAX_SECONDS) ?? (int)ceil(15 / $maxAttempts));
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
     * @param array<string, mixed> $data the decoded order object returned by the finalize request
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
    private function doAsyncOrderFinalization(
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

            sleep($this->getTransport()->getRetryAfter($response, $maxRetryAfter) ?? $delay);

            $response = $this->signedRequest($order->getURL(), null);
            $data = json_decode((string)$response->getBody(), true);
            $data = is_array($data) ? $data : [];
        }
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
    private function registerAccount(): Account
    {
        $newAccountUrl = $this->getUrl(self::DIRECTORY_NEW_ACCOUNT);
        $response = $this->signedRequest(
            $newAccountUrl,
            $this->getNewAccountPayload($this->getAccountKey()->getJwk(), $newAccountUrl),
            true
        );

        $url = $response->getHeaderLine('Location');
        if ($url === '') {
            throw new GenericYaacException('No account URL received from ' . $this->getUrl(self::DIRECTORY_NEW_ACCOUNT));
        }

        return $this->accountFromResponse($response, $url);
    }

    /**
     * The payload of the newAccount request, which registers the account or looks up the existing one
     *
     * Extension point: override it to add fields to the registration, e.g. an External Account Binding
     * (RFC 8555, section 7.3.4), which some CAs require, by extending the payload of parent::getNewAccountPayload().
     *
     * @param array<string, string> $accountJwk the public account key as JWK, e.g. the payload of an External Account Binding
     * @param string $newAccountUrl the URL the payload is sent to, e.g. the "url" of an External Account Binding
     * @return array<string, mixed> the payload, by default the contact and the agreement to the terms of service
     */
    protected function getNewAccountPayload(array $accountJwk, string $newAccountUrl): array
    {
        return [
            'contact' => [
                'mailto:' . $this->getOption('username'),
            ],
            'termsOfServiceAgreed' => true,
        ];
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
    private function getAccountUrl(): string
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
                // the constructor requires fs unless an account_key instance is given
                $this->filesystem ?? throw new LogicException('No filesystem option supplied'),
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
     * Returns the self-test, created from the self_test option on first use
     *
     * @throws LogicException when a self_test Closure does not return a SelfTestInterface
     */
    private function getSelfTester(): SelfTestInterface
    {
        return $this->selfTester ??= $this->resolveComponent(
            'self_test',
            SelfTestInterface::class,
            fn() => new SelfTester($this->getOption('self_test_http_client'), $this->getOption('request_factory'))
        );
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
        return $this->getTransport()->getUrl($directory);
    }

    /**
     * Sign the payload with the account key and send it to the ACME API, see AcmeTransport::signedRequest()
     *
     * @param bool $useJwk sign with the account key (jwk) instead of the account URL (kid), only for newAccount
     */
    private function signedRequest(string $url, mixed $payload, bool $useJwk = false): ResponseInterface
    {
        return $this->getTransport()->signedRequest(
            $url,
            $payload,
            $this->getAccountKey(),
            $useJwk ? null : $this->getAccountUrl()
        );
    }

    private function getTransport(): AcmeTransport
    {
        return $this->transport ??= new AcmeTransport(
            $this->getOption(
                'baseUriOverride',
                $this->getOption('mode', self::MODE_LIVE) == self::MODE_LIVE ? self::DIRECTORY_LIVE : self::DIRECTORY_STAGING
            ),
            $this->getOption('http_client'),
            $this->getOption('request_factory'),
            $this->getOption('stream_factory'),
            $this->getOption('user_agent'),
            $this->getOption('http_timeout', self::HTTP_TIMEOUT),
            $this->getOption('source_ip')
        );
    }

    private function accountFromResponse(ResponseInterface $response, string $url): Account
    {
        $data = json_decode((string)$response->getBody(), true);

        // "createdAt" is not part of RFC 8555 and only informational, use the current time if it is missing or invalid
        try {
            $date = Helper::parseDate(is_string($data['createdAt'] ?? null) ? $data['createdAt'] : '');
        } catch (GenericYaacException) {
            $date = new DateTime();
        }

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
     * @throws CertificateParsingException
     */
    private function getCertificateChain(string $certificateUrl): string
    {
        $certificateResponse = $this->signedRequest($certificateUrl, null);
        // normalize line endings to LF and remove empty lines between the certificates
        $chain = str_replace(["\r\n", "\r"], "\n", (string)$certificateResponse->getBody());
        $chain = preg_replace('/^[ \t]*\n+/m', '', $chain);
        if ($chain === null) {
            throw new CertificateParsingException('Could not parse the certificate chain received from ' . $certificateUrl);
        }

        return $chain;
    }

    /**
     * Get a defined option
     *
     * @param string $key
     * @param mixed $default returned if the option is not set or null
     * @return mixed
     */
    private function getOption(string $key, mixed $default = null): mixed
    {
        if (isset($this->config[$key])) {
            return $this->config[$key];
        }

        return $default;
    }

    /**
     * Request an order resource and build an Order object from the response
     *
     * @param string $url the newOrder URL or the URL of an existing order (POST-as-GET)
     * @param array<string, mixed>|null $payload payload to sign, null for POST-as-GET
     * @param string[]|null $domains domains of the order, taken from the response identifiers if omitted
     * @return Order
     * @throws AcmeException
     * @throws ClientExceptionInterface
     * @throws FilesystemException
     * @throws GenericYaacException
     * @throws OpensslKeyParsingException
     * @throws OpensslSignatureGenerationException
     * @throws GenericYaacException also when the order contains an invalid date
     */
    private function orderFromRequest(string $url, ?array $payload, ?array $domains = null): Order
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

}
