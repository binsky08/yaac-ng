# yaac-ng - Yet another ACME client (Next-Gen)

<!-- keep the PHP versions in sync with the test matrix in .github/workflows/tests.yml -->
[![Tests](https://github.com/binsky08/yaac-ng/actions/workflows/tests.yml/badge.svg?branch=master)](https://github.com/binsky08/yaac-ng/actions/workflows/tests.yml?query=branch%3Amaster)
[![PHP 8.2 | 8.3 | 8.4 | 8.5 | 8.6](https://img.shields.io/badge/PHP-8.2%20%7C%208.3%20%7C%208.4%20%7C%208.5%20%7C%208.6-777BB4?logo=php&logoColor=white)](https://github.com/binsky08/yaac-ng/actions/workflows/tests.yml?query=branch%3Amaster)

Written in PHP, this client aims to be a simplified and decoupled Let’s Encrypt client, based on [ACME V2](https://tools.ietf.org/html/rfc8555).
This fork of [afosto/yaac](https://github.com/afosto/yaac) combines some fixes and improvements,
as the original project seems nearly unmaintained.

This is **not** a simple drop-in for the `afosto/yaac` package, since I changed namespaces, classes and code structure.

## Decoupled from a filesystem or webserver

Instead of, for example, writing the certificate to the disk under an nginx configuration, this client just returns the 
data (the certificate and private key).

## Why

Almost all clients are coupled to a type of webserver or a fixed (set of) domain(s). This package can be extremely 
useful in case you need to dynamically fetch and install certificates.


## Requirements

- PHP 8.2+
- openssl
- [Flysystem](http://flysystem.thephpleague.com/) 3 (any adapter would do) - to store the Lets Encrypt account information
- a [PSR-18](https://www.php-fig.org/psr/psr-18/) HTTP client - [Guzzle](https://docs.guzzlephp.org/) 7 or 8 is used and shipped by default


## Upgrading from v2 to v3

v3 sends all HTTP requests through PSR-18 instead of calling Guzzle directly (see [Use your own HTTP client](#use-your-own-http-client)).
Typical usage of the `Client` stays the same, but check the following breaking changes:

- **PHP 8.2 or newer is required** (supported: PHP 8.2 to 8.6). PHP 8.0 and 8.1 are no longer supported.
- **Guzzle 6 is no longer supported**, because it does not implement PSR-18. Guzzle `^7.4.5` and `^8.0` are
  supported, together with `guzzlehttp/psr7` `^2.4.5` or `^3.0`. If your project pins Guzzle 6, upgrade it first.
- **Flysystem 1 is no longer supported**, only `league/flysystem` `^3.0`. If you still use Flysystem 1, follow its
  [upgrade guide](https://flysystem.thephpleague.com/docs/upgrade-from-1.x/) and pass a Flysystem 3 `Filesystem` with
  an equivalent adapter (e.g. `League\Flysystem\Local\LocalFilesystemAdapter` instead of `League\Flysystem\Adapter\Local`).
  The account keys are stored at the same paths, so existing accounts keep working.
- **ACME errors throw `AcmeException` instead of Guzzle exceptions.** When the ACME server answers with an error
  status (including the directory and nonce requests), a `binsky\yaac\Exceptions\AcmeException` is thrown instead of
  `GuzzleHttp\Exception\ClientException` / `ServerException`. Replace `catch (ClientException $e)` or
  `catch (GuzzleException $e)` around ACME calls with `catch (AcmeException $e)`; `getResponse()` is still available,
  and the problem document is exposed through `getType()`, `getDetail()` and `getProblem()`
  (see [Error handling](#error-handling)).
- **Network errors are `Psr\Http\Client\ClientExceptionInterface`.** Guzzle's `ConnectException` and
  `RequestException` implement it, so `catch (GuzzleException $e)` still catches network errors of the default
  client, but catching the PSR-18 interface also works with other HTTP clients. The `@throws` annotations now
  name `AcmeException` and `ClientExceptionInterface` instead of `GuzzleException`.
- **An invalid ACME directory throws `GenericYaacException`** (`Invalid ACME directory received from ...`) instead of
  Guzzle's `InvalidArgumentException` from `Utils::jsonDecode()`.
- **The constructor no longer sends requests.** v2 fetched the ACME directory, generated the account key if needed
  and registered the account (with two `newAccount` requests) in the constructor. Now this happens on first use, with
  one `newAccount` request, so connection, ACME and key errors are thrown by the first method that needs them instead
  of by `new Client()`, which only throws a `LogicException` for an invalid configuration. Call `getAccount()` right
  after creating the client to keep failing early. `getAccount()` now fetches the account data with a POST-as-GET
  request to the account URL instead of a `newAccount` request with `onlyReturnExisting`.
- **Subclasses of `Client` can no longer override its internals.** In v2 almost every method and property was
  `protected`, so subclasses could replace any step. In v3 they are private, and the client is split into replaceable
  parts. Subclassing still works to add own methods or to wrap the public ones, but instead of overriding internals,
  use the options:

  | v2: override | v3: use |
  |---|---|
  | `getHttpClient()`, `getSelfTestClient()`, `getSelfTestDNSClient()` | the `http_client`, `self_test_http_client`, `request_factory` and `stream_factory` options, see [Use your own HTTP client](#use-your-own-http-client) |
  | `getAccountKey()`, `getJWKHeader()`, `getDigest()`, `loadKeys()`, `getPath()` | the `account_key` option, see [Use your own account key](#use-your-own-account-key) |
  | `selfHttpTest()`, `selfDNSTest()` | the `self_test` option, see [Use your own self-test](#use-your-own-self-test) |
  | `tosAgree()`, `init()` (account registration) | the protected `getNewAccountPayload()`, see [Extend the account registration](#extend-the-account-registration) |
  | `getUrl()` | it is public now |

  `getNewAccountPayload()` is the only protected method; it and the public methods are the API of the client.
- **The HTTP self-test is stricter:** the challenge file must be served with status `200`, and up to 10 redirects
  are followed by the library itself (previously Guzzle's default of 5).
- **`source_ip` now takes effect.** v2 passed it as Guzzle 3 `curl.options`, which Guzzle 6 and newer silently
  ignore. The default Guzzle client now really binds to the given address, so make sure it is a local address of
  the host. It has no effect when you supply your own `http_client`.
- **The default ACME client has timeouts.** v2 waited forever for an unresponsive ACME server. Now a request fails
  with a `Psr\Http\Client\ClientExceptionInterface` after 120 seconds, or after 10 seconds without connection. If
  your CA finalizes orders synchronously and takes even longer to issue a certificate, raise the timeout with the
  new `http_timeout` option.
- **`getOrder()` only accepts the order URL.** v2 also accepted an order ID, printed a warning and guessed the URL
  from the Let's Encrypt URL layout, which fails with other CAs. Passing anything but an absolute HTTP(S) URL now
  throws an `InvalidArgumentException`. Store `$order->getURL()` instead of `$order->getId()` to fetch the order
  again. The parameter was renamed from `$idOrUrl` to `$url`, which matters if you use named arguments.
- **Missing challenges are `null` instead of `false`.** `Authorization::getHttpChallenge()`, `getDnsChallenge()`,
  `getFile()` and `getTxtRecord()` return `null` when the ACME server offers no such challenge (e.g. no HTTP-01
  challenge for wildcard domains). Replace checks like `=== false` with `=== null`; truthiness checks like
  `if ($authorization->getFile())` keep working.
- **Domains are validated.** `createOrder()` and `Helper::getCsr()` throw an `InvalidArgumentException` for an
  empty list and for anything but ASCII domain names (optionally with `*.` prefix), before a request is sent. v2 put
  them unchecked into the requests and into the OpenSSL configuration of the CSR, where a domain with a line break
  could change the configuration. Pass internationalized domains as A-labels (`idn_to_ascii()`).
- **`Helper` methods have parameter types.** `toDer(string)`, `toSafeString(string)`,
  `getCertExpiryDate(OpenSSLCertificate|string)` and `getCsr(array, OpenSSLAsymmetricKey|string)` declare the types
  they always expected. `toDer()` now ignores the `-----BEGIN/END-----` lines wherever they are (v2 decoded the footer
  into the DER when the PEM ended with a line break) and throws a `CertificateParsingException` for invalid base64.
- **`validate()` throws a `ChallengeFailedException` when the validation failed.** v2 kept polling the invalid
  authorization until all attempts were used up and then returned `false`. `false` now only means that the
  authorization is still pending. The exception carries the reason reported by the CA (see
  [Request validation](#request-validation)).
- **`getCertificate()` throws an `OrderFailedException` when the CA failed to issue the certificate**, with the
  reported error, instead of the `GenericYaacException` "Could not obtain certificate". If the order is still
  processing after the last attempt, a `GenericYaacException` with a more detailed message is still thrown.
  `Retry-After` headers are now respected before every poll, not only after the finalization, and the protected
  method `doAsyncOrderFinalization()` returns the chain or throws instead of returning `null`.


## Getting started

Getting started is easy. First install the client, then you need to construct a flysystem filesystem, instantiate the 
client and you can start requesting certificates.

### Installation

Installing this package is done easily with composer. 
```bash
composer require binsky/yaac-ng
```

### Instantiate the client

To start the client you need 3 things; a username for your Let’s Encrypt account, a bootstrapped Flysystem and you need to 
decide whether you want to issue `Fake LE Intermediate X1` (staging: `MODE_STAGING`) or `Let's Encrypt Authority X3` 
(live: `MODE_LIVE`, use for production) certificates.

```php
use binsky\yaac\Client;
use League\Flysystem\Local\LocalFilesystemAdapter;
use League\Flysystem\Filesystem;
 
//Prepare flysystem
$adapter = new LocalFilesystemAdapter('data');
$filesystem = new Filesystem($adapter);
 
//Construct the client
$client = new Client([
    'username' => 'example@example.org',
    'fs'       => $filesystem,
    'mode'     => Client::MODE_STAGING,
]);
```

Creating the client sends no request and does not access the filesystem. On first use, e.g. when creating an order,
the client fetches the ACME directory, loads the account key (a new one is generated and stored if there is none) and
creates the Let’s Encrypt account, agreeing to the terms of service, or looks up the existing one. To do this right
away, e.g. to detect connection or account problems early, call `getAccount()`:

```php
$account = $client->getAccount();
$account->getAccountURL();
```


### Use your own HTTP client

All HTTP requests are sent through [PSR-18](https://www.php-fig.org/psr/psr-18/) clients and built with
[PSR-17](https://www.php-fig.org/psr/psr-17/) factories. By default Guzzle (7 or 8) is used, but any implementation
can be supplied, e.g. to add a proxy, logging or custom timeouts:

```php
$client = new Client([
    'username'              => 'example@example.org',
    'fs'                    => $filesystem,
    'mode'                  => Client::MODE_STAGING,
    // PSR-18 client for the ACME API
    'http_client'           => $psr18Client,
    // PSR-18 client for the HTTP and DNS self-tests, see below
    'self_test_http_client' => $psr18SelfTestClient,
    // PSR-17 factories, default to guzzlehttp/psr7
    'request_factory'       => $psr17Factory,
    'stream_factory'        => $psr17Factory,
]);
```

Every option is optional. Without `http_client`, a Guzzle client with a timeout of 120 seconds per request and
10 seconds to connect is used. The `http_timeout` option changes the timeout per request (e.g. `'http_timeout' => 300`
for a CA that takes even longer to issue a certificate synchronously), and the `source_ip` option makes the client
bind to the given local IP address. Without `self_test_http_client`, the self-tests use Guzzle clients with short timeouts, that
accept any certificate when a challenge URL redirects to HTTPS (like Let's Encrypt does). Redirects are followed by
the library itself, so the supplied client does not need to follow them.

As RFC 8555 requires, every ACME request carries a `User-Agent` naming this library, its version and the PHP version,
e.g. `yaac-ng/3.0.0 PHP/8.4 GuzzleHttp/7` (the HTTP client is only named if it is a Guzzle client). To identify your
application as well, pass its name and version as `user_agent` option, e.g. `'user_agent' => 'my-app/1.2'`, which is
sent in front of it: `my-app/1.2 yaac-ng/3.0.0 PHP/8.4 GuzzleHttp/7`.


### Use your own account key

By default, the account key is an RSA key stored in the filesystem at `<basePath>/<username>/account.pem`
(`binsky\yaac\AccountKey\FilesystemAccountKey`), generated on first use. To keep it elsewhere, e.g. in an HSM, a KMS
or Vault, implement `binsky\yaac\AccountKey\AccountKeyInterface` and pass it as `account_key` option. The `fs` option
is not needed then:

```php
use binsky\yaac\AccountKey\AccountKeyInterface;

class VaultAccountKey implements AccountKeyInterface
{
    public function getAlgorithm(): string { return 'RS256'; }  // JWS algorithm of the signatures
    public function getJwk(): array { /* public key as JWK: e, kty, n */ }
    public function sign(string $data): string { /* raw RS256 signature */ }
}

$client = new Client([
    'username'    => 'example@example.org',
    'mode'        => Client::MODE_STAGING,
    'account_key' => new VaultAccountKey(),
]);
```

To change the behaviour of the default account key instead, pass a Closure. It receives the default account key and
returns the one to use, e.g. a decorator that logs every signature:

```php
$client = new Client([
    'username'    => 'example@example.org',
    'fs'          => $filesystem,
    'account_key' => fn(AccountKeyInterface $default) => new LoggingAccountKey($default, $logger),
]);
```

The account belongs to the public key: another key means another ACME account.


### Extend the account registration

The account is registered with the contact (`mailto:<username>`) and the agreement to the terms of service.
Some CAs require more, e.g. an [External Account Binding](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3.4) (EAB).
To add fields, extend the client and override `getNewAccountPayload()`, which receives the public account key as JWK
and the URL the registration is sent to:

```php
class EabClient extends Client
{
    protected function getNewAccountPayload(array $accountJwk, string $newAccountUrl): array
    {
        return parent::getNewAccountPayload($accountJwk, $newAccountUrl) + [
            // a JWS of $accountJwk, signed with the HMAC key of your CA for the $newAccountUrl
            'externalAccountBinding' => $this->createEab($accountJwk, $newAccountUrl),
        ];
    }
}
```

The payload is only sent when the account is registered (or looked up) on first use, see [Instantiate the client](#instantiate-the-client).


### Error handling

When the ACME server rejects a request, a `binsky\yaac\Exceptions\AcmeException` is thrown. It carries the
[problem document](https://www.rfc-editor.org/rfc/rfc8555.html#section-6.7) of the server:

```php
use binsky\yaac\Exceptions\AcmeException;

try {
    $order = $client->createOrder(['example.org']);
} catch (AcmeException $e) {
    $e->getStatusCode(); // e.g. 400
    $e->getType();       // e.g. "urn:ietf:params:acme:error:rejectedIdentifier"
    $e->getDetail();     // human readable description of the error
    $e->getResponse();   // the PSR-7 response
}
```

When the ACME server reports that a challenge or an order failed, a `ChallengeFailedException` (see [Request validation](#request-validation))
or an `OrderFailedException` (see [Get the certificate](#get-the-certificate)) is thrown.
Like `AcmeException`, they extend `binsky\yaac\Exceptions\ProblemException`, which provides `getType()`,
`getDetail()` and `getProblem()`.

Requests the ACME server rejects because of their anti-replay nonce (`urn:ietf:params:acme:error:badNonce`) are
retried with a fresh nonce up to 3 times (`Client::BAD_NONCE_RETRIES`), before the `AcmeException` is thrown.

Network errors are thrown by the HTTP client as `Psr\Http\Client\ClientExceptionInterface`. Apart from a
`LogicException` for an invalid configuration and an `InvalidArgumentException` for an invalid argument (e.g. an
order ID passed to `getOrder()`), the exceptions of this library (including `AcmeException`) extend
`binsky\yaac\Exceptions\YaacException`.


### Create an order

To start retrieving certificates, we need to create an order first. This is done as follows:

```php
$order = $client->createOrder(['example.org', 'www.example.org']);
```

In the example above the primary domain is followed by a secondary domain(s). Make sure that for each domain you are 
able to prove ownership. As a result the certificate will be valid for all provided domains.

The domains must be ASCII domain names, optionally with a `*.` wildcard prefix; pass internationalized domains as
A-labels, e.g. `xn--bcher-kva.example` for `bücher.example` (see `idn_to_ascii()`). Anything else, e.g. a domain
with spaces, commas or line breaks, throws an `InvalidArgumentException` before a request is sent.

To continue with an order later (e.g. in another process), store its URL and fetch it again:

```php
$url = $order->getURL();
// ...
$order = $client->getOrder($url);
```


### Prove ownership

Before you can obtain a certificate for a given domain you need to prove that you own the given domain(s).
We request the authorizations to prove ownership. Obtain the authorizations for order. For each domain supplied in the 
create order request an authorization is returned.                                     
```php
$authorizations = $client->authorize($order);
```
You now have an array of `Authorization` objects. These have the challenges you can use (both `DNS` and `HTTP`) to 
provide proof of ownership. 


#### HTTP validation

HTTP validation (where serve specific content at a specific url on the domain, like: 
`example.org/.well-known/acme-challenge/*`) is done as follows:

Use the following example to get the HTTP validation going. First obtain the challenges, the next step is to make the 
challenges accessible from 
```php
foreach ($authorizations as $authorization) {
    $file = $authorization->getFile();
    file_put_contents($file->getFilename(), $file->getContents());   
}
```

> If you need a wildcard certificate, you will need to use DNS validation, see below


#### DNS validation

You can also use DNS validation - to do this, you will need access to an API of your DNS 
provider to create TXT records for the target domains.

```php
foreach ($authorizations as $authorization) {
    $txtRecord = $authorization->getTxtRecord();
    
    //To get the name of the TXT record call:
    $txtRecord->getName();

    //To get the value of the TXT record call:
    $txtRecord->getValue();
}
```


### Self test

After exposing the challenges (made accessible through HTTP or DNS) we should perform a self test just to 
be sure it works before asking Let's Encrypt to validate ownership.

For a HTTP challenge test call:
```php
if (!$client->selfTest($authorization, Client::VALIDATION_HTTP)) {
    throw new \Exception('Could not verify ownership via HTTP');
}
```

For a DNS test call:

```php
if (!$client->selfTest($authorization, Client::VALIDATION_DNS)) {
    throw new \Exception('Could not verify ownership via DNS');
}
sleep(30); // this further sleep is recommended, depending on your DNS provider, see below
``` 

With DNS validation, after the `selfTest` has confirmed that DNS has been updated, it is 
recommended you wait some additional time before proceeding, e.g. `sleep(30);`. This is
because Let’s Encrypt will perform [multiple viewpoint validation](https://community.letsencrypt.org/t/acme-v1-v2-validating-challenges-from-multiple-network-vantage-points/112253),
and your DNS provider may not have completed propagating the changes across their network. 

If you proceed too soon, [Let's Encrypt will fail to validate](https://community.letsencrypt.org/t/during-secondary-validation-incorrect-txt-record/113643).


#### Use your own self-test

The default self-test (`binsky\yaac\SelfTest\SelfTester`) fetches the challenge file over HTTP and looks the TXT
record up via Cloudflare's DNS-over-HTTPS API, which cannot see records of internal zones or split-horizon DNS.
To check the challenges differently, implement `binsky\yaac\SelfTest\SelfTestInterface` and pass it as `self_test` option.
To change only one of the two tests, pass a Closure: it receives the default self-test and returns the one to use,
e.g. a decorator that keeps the HTTP self-test and queries your own resolver:

```php
use binsky\yaac\Data\Authorization;
use binsky\yaac\SelfTest\SelfTestInterface;

$client = new Client([
    'username'  => 'example@example.org',
    'fs'        => $filesystem,
    'self_test' => fn(SelfTestInterface $default) => new class($default) implements SelfTestInterface {
        public function __construct(private SelfTestInterface $default) {}

        public function testHttp(Authorization $authorization, int $maxAttempts): bool
        {
            return $this->default->testHttp($authorization, $maxAttempts);
        }

        public function testDns(Authorization $authorization, int $maxAttempts): bool
        {
            $record = $authorization->getTxtRecord();
            // e.g. ask the resolver of the system instead of Cloudflare
            return in_array($record->getValue(), array_column(dns_get_record($record->getName(), DNS_TXT), 'txt'), true);
        }
    },
]);
```


### Request validation

Next step is to request validation of ownership. For each authorization (domain) we ask Let’s Encrypt to verify the 
challenge. 

For HTTP validation:
```php
foreach ($authorizations as $authorization) {
    $client->validate($authorization->getHttpChallenge(), 15);
}
```

For DNS validation:
```php
foreach ($authorizations as $authorization) {
    $client->validate($authorization->getDnsChallenge(), 15);
}
```

`validate()` asks Let’s Encrypt to validate the challenge and then polls the authorization up to 15 times (it might
take Let’s Encrypt a few seconds to validate the challenge), waiting between the attempts as long as a `Retry-After`
header asks for (at most 30 seconds), or a few seconds without such a header. It returns `true` once the
authorization is valid, and `false` if it is still pending after the last attempt, so you can call it again later.

If the validation failed, the authorization becomes invalid and will never be valid again, so `validate()` throws a
`binsky\yaac\Exceptions\ChallengeFailedException` with the reason reported by Let’s Encrypt. Fix the cause and start
over with a new order:

```php
use binsky\yaac\Exceptions\ChallengeFailedException;

try {
    $client->validate($authorization->getHttpChallenge(), 15);
} catch (ChallengeFailedException $e) {
    $e->getMessage(); // e.g. "Validation of the http-01 challenge for example.org failed:
                      // urn:ietf:params:acme:error:unauthorized (Invalid response from http://...: 404)"
    $e->getType();    // e.g. "urn:ietf:params:acme:error:unauthorized"
    $e->getDetail();  // the reason reported by the ACME server
    $e->getAuthorizationData(); // the authorization object, incl. the "validationRecord" of the challenges
}
```


### Get the certificate

Now to know if we can request a certificate for the order, test if the order is ready as follows:

```php
if ($client->isReady($order)) {
    //The validation was successful.
}
```

We now know validation was completed and can obtain the certificate. This is done as follows:

```php
$certificate = $client->getCertificate($order);
```

By default a new RSA key of `key_length` bits is generated for the certificate. To use another key,
for example an ECDSA P-384 key, generate it yourself and pass it as an (unencrypted) PEM string:

```php
$key = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name'       => 'secp384r1',
]);
openssl_pkey_export($key, $pem);

$certificate = $client->getCertificate($order, privateKey: $pem);
```

This only affects the certificate key: the account key stays an RSA key, so `key_length` must remain
a valid RSA key size (2048 or more). Let's Encrypt accepts the ECDSA curves P-256 (`prime256v1`) and
P-384 (`secp384r1`).

Let's Encrypt may issue the certificate asynchronously. `getCertificate()` then polls the order up to `$maxAttempts`
(15) times, waiting as long as a `Retry-After` header asks for, but at most `$respectRetryAfterBelowNSeconds` (30)
seconds, or `$delay` (1) seconds without such a header:

```php
$certificate = $client->getCertificate($order, maxAttempts: 15, delay: 1, respectRetryAfterBelowNSeconds: 30);
```

If the CA fails to issue the certificate, the order becomes invalid and a
`binsky\yaac\Exceptions\OrderFailedException` with the reported error (`getType()`, `getDetail()`) is thrown. If the
order is still processing after the last attempt, a `GenericYaacException` is thrown.

We now have the certificate, to store it on the filesystem:
```php
//Store the certificate and private key where you need it
file_put_contents('certificate.cert', $certificate->getCertificate());
file_put_contents('private.key', $certificate->getPrivateKey());
```

>To get a seperate intermediate certificate and domain certificate:
>```php
>$domainCertificate = $certificate->getCertificate(false);
>$intermediateCertificate = $certificate->getIntermediate();
>```
>If the CA sends more than one intermediate certificate, `getIntermediate()` returns all of them, separated by a line
>break, and `getIntermediates()` returns them as an array.

A certificate chain without intermediate certificate is rejected with a `CertificateParsingException`, since most
TLS clients cannot verify such a certificate unless they trust its issuer directly. Public CAs like Let's Encrypt
always send an intermediate. If you use a private CA that issues certificates directly from its root, set the
`allow_chain_without_intermediate` option to `true` when creating the client: `getCertificate()` then only contains
the end-entity certificate, and `getIntermediate()` / `getIntermediates()` are empty.

### Running the tests

The tests come in two layers:

1. **Unit and client tests** (`tests/Unit`, `tests/Client`) run fully offline in a few seconds. The ACME
   server, the challenge web servers and the DNS-over-HTTPS API used by the self tests are simulated
   in-process. The fake ACME server verifies every request the client sends (JWS signatures, nonces,
   POST-as-GET, challenge responses, CSR contents), issues real certificates from a throw-away test CA
   and can simulate edge cases a real server cannot easily produce (asynchronous finalization,
   `Retry-After` handling, failed issuance, unusual challenge types).

   ```bash
   composer install
   composer test
   ```

2. **Integration tests** (`tests/Integration`) run the whole flow (account, order, HTTP-01 and DNS-01
   validation, wildcard and ECDSA certificates) against [Pebble](https://github.com/letsencrypt/pebble),
   Let's Encrypt's ACME test server, in strict mode. `tests/pebble.sh` starts Pebble and
   `pebble-challtestsrv`, via Docker if available, otherwise by downloading the release binaries
   to `.pebble/`. Without a running Pebble these tests are skipped.

   ```bash
   tests/pebble.sh start
   composer test:integration
   tests/pebble.sh stop
   ```

Both layers run on GitHub Actions: the first for all supported PHP versions with the newest and the
oldest allowed dependency versions, the integration tests for the oldest and newest PHP version.

[PHPStan](https://phpstan.org/) checks the library on level 8 and the tests on level 5, against all supported PHP
versions; GitHub Actions runs it as well:

```bash
composer analyse
```

### Who is using it?

Are you using this package? I would love to know.
Please send a PR to enlist your project or company.

#### Public users of the original afosto/yaac package

- [Afosto SaaS BV](https://afosto.com)
- [Aitrex - Free Let's Encrypt SSL Certificate Generator](https://aitrex.com/freessl.php)
- [Web Whales](https://webwhales.nl)
- [do.de](https://www.do.de)
- [punchsalad.com](https://punchsalad.com/ssl-certificate-generator/)
- [Spreadly](https://spreadly.app)
- [SslForWeb](https://sslforweb.com)
- [SslsForFree](https://sslsforfree.com)
