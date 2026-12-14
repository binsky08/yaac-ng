# yaac-ng - Yet another ACME client (Next-Gen)

<!-- keep the PHP versions in sync with the test matrix in .github/workflows/tests.yml -->
[![Tests](https://github.com/binsky08/yaac-ng/actions/workflows/tests.yml/badge.svg?branch=master)](https://github.com/binsky08/yaac-ng/actions/workflows/tests.yml?query=branch%3Amaster)
[![PHP 8.2 | 8.3 | 8.4 | 8.5 | 8.6](https://img.shields.io/badge/PHP-8.2%20%7C%208.3%20%7C%208.4%20%7C%208.5%20%7C%208.6-777BB4?logo=php&logoColor=white)](https://github.com/binsky08/yaac-ng/actions/workflows/tests.yml?query=branch%3Amaster)

A PHP library to obtain certificates from Let's Encrypt and any other [ACME v2](https://www.rfc-editor.org/rfc/rfc8555)
(RFC 8555) certificate authority.

yaac-ng does not touch your web server or your certificate files: it creates the order, gives you the HTTP-01 file or
DNS-01 record to publish, validates the challenges and returns the certificate and its private key. Where they go is
up to you, which makes it a good fit for applications that issue certificates dynamically, e.g. for customer domains.

```php
$client = new Client(['username' => 'ops@example.org', 'fs' => $filesystem, 'mode' => Client::MODE_STAGING]);

$order = $client->createOrder(['example.org', 'www.example.org']);
// publish the challenges, validate them, then:
$certificate = $client->getCertificate($order);
```

## Features

- **Any HTTP client:** all requests go through [PSR-18](https://www.php-fig.org/psr/psr-18/), with Guzzle 7 or 8 as
  default, so proxies, logging, timeouts or a different client are a matter of configuration.
- **Robust protocol handling:** nonces are reused and `badNonce` rejections retried, `Retry-After` is respected while
  polling, asynchronous order finalization is supported, and requests carry a proper `User-Agent`.
- **Clear errors:** failures carry the problem document of the CA, e.g. why a challenge validation failed
  (`ChallengeFailedException`) or why the certificate could not be issued (`OrderFailedException`).
- **Replaceable parts:** keep the account key in an HSM, a KMS or Vault instead of the filesystem, use your own DNS
  resolver for the self-test, or extend the account registration, e.g. for an External Account Binding.
- **Any ACME CA:** Let's Encrypt production and staging, or any other directory URL, including private CAs that issue
  directly from their root.
- **Safe and predictable:** domains are validated before anything is sent, no network or filesystem access happens
  before first use, and each certificate gets a newly generated RSA key unless you pass your own, e.g. an ECDSA key.
- **Well tested:** an offline test suite against a strict fake ACME server, integration tests against
  [Pebble](https://github.com/letsencrypt/pebble), and PHPStan on level 8, for the supported PHP versions.

Upgrading from v2? See [Upgrading from v2 to v3](#upgrading-from-v2-to-v3).

yaac-ng started as a fork of [afosto/yaac](https://github.com/afosto/yaac) (Apache License 2.0) and has since been
largely rewritten; it is not a drop-in replacement for it.


## Requirements

- PHP 8.2 to 8.6, with the openssl extension
- a [PSR-18](https://www.php-fig.org/psr/psr-18/) HTTP client - [Guzzle](https://docs.guzzlephp.org/) 7 or 8 is used
  and installed by default
- [Flysystem](https://flysystem.thephpleague.com/) 3 (any adapter) to store the account key, unless you supply your own
  [account key](#use-your-own-account-key)


## Getting started

This guide takes you from the installation to a stored certificate, with the default settings: Let's Encrypt as CA,
the account key in a local directory and the HTTP-01 challenge (DNS-01 is shown as well). The steps are:

1. [install](#installation) the library and [create the client](#instantiate-the-client)
2. [create an order](#create-an-order) for your domains
3. [prove that you control them](#prove-ownership) by publishing a file or a DNS record for each domain
4. [test](#self-test) that it is reachable, then [let Let's Encrypt validate it](#request-validation)
5. [get the certificate](#get-the-certificate) and [store it](#store-and-renew-the-certificate)

The [complete example](#complete-example) puts these steps into one script.

> Use Let's Encrypt's **staging** environment until everything works. Its certificates are not trusted by browsers,
> but its [rate limits](https://letsencrypt.org/docs/rate-limits/) are much higher, so failed attempts do not lock
> you out of production.


### Installation

```bash
composer require binsky/yaac-ng
```

This also installs Guzzle as HTTP client and Flysystem 3 with its local adapter.


### Instantiate the client

The client needs a contact email address as `username`, a [Flysystem](https://flysystem.thephpleague.com/)
filesystem to store the account key in, and the environment: `Client::MODE_STAGING` while you try it out,
`Client::MODE_LIVE` (the default) for real certificates.

```php
use binsky\yaac\Client;
use League\Flysystem\Filesystem;
use League\Flysystem\Local\LocalFilesystemAdapter;

$client = new Client([
    'username' => 'ops@example.org',
    'fs'       => new Filesystem(new LocalFilesystemAdapter('/var/lib/acme')),
    'mode'     => Client::MODE_STAGING,
]);
```

The account key is stored in that filesystem at `le/ops-example-org/account.pem` (the username in lower case, with
`-` for everything but letters and digits). Keep it outside the web root and private: it identifies your ACME account.
If it is lost, a new account is simply created.

Creating the client sends no request and does not access the filesystem. On first use, e.g. when creating an order,
the client fetches the ACME directory, loads the account key (a new one is generated and stored if there is none) and
creates the Let’s Encrypt account, agreeing to the terms of service, or looks up the existing one. To do this right
away, e.g. to detect connection or account problems early, call `getAccount()`:

```php
$account = $client->getAccount();
$account->getAccountURL();
```


### Create an order

An order requests one certificate for one or more domains:

```php
$order = $client->createOrder(['example.org', 'www.example.org']);
```

The certificate will be valid for all of them, so you need to prove that you control each one. The first domain of
at most 64 characters becomes the common name of the certificate.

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

For each domain of the order, Let's Encrypt wants proof that you control it. `authorize()` returns one
`Authorization` per domain, each offering two ways to prove it: a file served over HTTP (HTTP-01) or a DNS record
(DNS-01). Choose one per domain.

```php
$authorizations = $client->authorize($order);
```


#### HTTP validation

Let's Encrypt fetches `http://<domain>/.well-known/acme-challenge/<filename>` and expects the given content. So for
each domain, put the file into the web root of the server answering for that domain on port 80:

```php
foreach ($authorizations as $authorization) {
    $file = $authorization->getFile();

    $directory = '/var/www/html/.well-known/acme-challenge';
    if (!is_dir($directory)) {
        mkdir($directory, 0755, true);
    }
    file_put_contents($directory . '/' . $file->getFilename(), $file->getContents());
}
```

Let's Encrypt starts with plain HTTP on port 80, but follows redirects, e.g. to HTTPS. You can delete the files once
the domain is validated.

> Wildcard domains (`*.example.org`) can only be validated with DNS-01: their `getFile()` and `getHttpChallenge()` are `null`.


#### DNS validation

For DNS-01, create a TXT record for each domain, typically through the API of your DNS provider:

```php
foreach ($authorizations as $authorization) {
    $record = $authorization->getTxtRecord();

    $record->getName();  // e.g. "_acme-challenge.example.org"
    $record->getValue(); // the content of the TXT record
}
```

The record of a wildcard domain `*.example.org` is `_acme-challenge.example.org` as well. If you order `example.org`
and `*.example.org` together, both values have to be present at the same time, as two TXT records with the same name.


### Self test

Before asking Let's Encrypt, check that the file or record is reachable, as a failed validation cannot be retried
(see [Request validation](#request-validation)).
`selfTest()` checks one authorization and returns `true` once it is reachable:

```php
foreach ($authorizations as $authorization) {
    if (!$client->selfTest($authorization, Client::VALIDATION_HTTP)) { // or Client::VALIDATION_DNS
        throw new \RuntimeException('The challenge of ' . $authorization->getDomain() . ' is not reachable');
    }
}
```

The HTTP self-test fetches the file like Let's Encrypt does, the DNS self-test looks the record up via Cloudflare's
DNS-over-HTTPS API; both try several times (15 by default, see the third parameter) before giving up.

With DNS validation, after the `selfTest` has confirmed that DNS has been updated,
it is recommended (but not necessarily required) you wait some additional time before proceeding, e.g. `sleep(15);`.
This is because Let’s Encrypt will perform [multiple viewpoint validation](https://community.letsencrypt.org/t/acme-v1-v2-validating-challenges-from-multiple-network-vantage-points/112253),
and your DNS provider may not have completed propagating the changes across their network. 

If you proceed too soon, [Let's Encrypt will fail to validate](https://community.letsencrypt.org/t/during-secondary-validation-incorrect-txt-record/113643).


### Request validation

Now ask Let's Encrypt to validate each domain, with the challenge you prepared:

```php
foreach ($authorizations as $authorization) {
    $challenge = $authorization->getHttpChallenge(); // or getDnsChallenge()

    if (!$client->validate($challenge)) {
        throw new \RuntimeException('The validation of ' . $authorization->getDomain() . ' is still pending');
    }
}
```

`validate()` asks Let’s Encrypt to validate the challenge and then polls the authorization up to 15 times (it might
take Let’s Encrypt a few seconds to validate the challenge), waiting between the attempts as long as a `Retry-After`
header asks for (at most 30 seconds), or a few seconds without such a header. It returns `true` once the
authorization is valid, and `false` if it is still pending after the last attempt, so you can call it again later.

If the validation failed, the authorization becomes invalid and will never be valid again, so `validate()` throws a
`binsky\yaac\Exceptions\ChallengeFailedException` with the reason reported by Let’s Encrypt.
Fix the cause and start over with a new order:

```php
use binsky\yaac\Exceptions\ChallengeFailedException;

try {
    $client->validate($authorization->getHttpChallenge());
} catch (ChallengeFailedException $e) {
    $e->getMessage(); // e.g. "Validation of the http-01 challenge for example.org failed:
                      // urn:ietf:params:acme:error:unauthorized (Invalid response from http://...: 404)"
    $e->getType();    // e.g. "urn:ietf:params:acme:error:unauthorized"
    $e->getDetail();  // the reason reported by the ACME server
    $e->getAuthorizationData(); // the authorization object, incl. the "validationRecord" of the challenges
}
```

Once all domains are validated, the order is ready, which `isReady($order)` confirms.


### Get the certificate

With all domains validated, request the certificate:

```php
$certificate = $client->getCertificate($order);
```

This generates a new private key for the certificate (RSA, 4096 bits by default, see the `key_length` option, or
[your own key](#use-your-own-certificate-key)), sends a certificate signing request and downloads the certificate.

Let's Encrypt may issue the certificate asynchronously. `getCertificate()` then polls the order up to `$maxAttempts`
(15) times, waiting as long as a `Retry-After` header asks for, but at most `$respectRetryAfterBelowNSeconds` (30)
seconds, or `$delay` (1) seconds without such a header:

```php
$certificate = $client->getCertificate($order, maxAttempts: 15, delay: 1, respectRetryAfterBelowNSeconds: 30);
```

If the CA fails to issue the certificate, the order becomes invalid and a
`binsky\yaac\Exceptions\OrderFailedException` with the reported error (`getType()`, `getDetail()`) is thrown.
If the order is still processing after the last attempt, a `GenericYaacException` is thrown.


### Store and renew the certificate

The `Certificate` holds everything a TLS server needs:

```php
$certificate->getCertificate();      // the certificate chain: your certificate followed by the intermediate(s),
                                     // what most servers expect (e.g. nginx ssl_certificate, Apache SSLCertificateFile)
$certificate->getPrivateKey();       // the private key (e.g. nginx ssl_certificate_key, Apache SSLCertificateKeyFile)
$certificate->getCertificate(false); // only your certificate
$certificate->getIntermediate();     // only the intermediate certificate(s), separated by a line break
$certificate->getIntermediates();    // the intermediate certificates as array
$certificate->getExpiryDate();       // when the certificate expires, as DateTime
```

Store the private key so that only the web server can read it, e.g.:

```php
file_put_contents('/etc/ssl/example.org/fullchain.pem', $certificate->getCertificate());

touch('/etc/ssl/example.org/privkey.pem');
chmod('/etc/ssl/example.org/privkey.pem', 0600); // before writing, so the key is never readable by others
file_put_contents('/etc/ssl/example.org/privkey.pem', $certificate->getPrivateKey());
```

Then reload the web server. Let's Encrypt certificates are valid for 90 days; renew them well before, e.g. when less
than 30 days are left (`getExpiryDate()`). Renewing is the same process as above: the stored account is reused, and
Let's Encrypt may even reuse recent validations, in which case `validate()` returns `true` right away.

Once everything works on staging, switch to `Client::MODE_LIVE` to get trusted certificates.


### Complete example

All steps for HTTP-01, from the order to the stored certificate:

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use binsky\yaac\Client;
use League\Flysystem\Filesystem;
use League\Flysystem\Local\LocalFilesystemAdapter;

$domains = ['example.org', 'www.example.org'];
$webRoot = '/var/www/html';            // served by http://example.org/ and http://www.example.org/
$target = '/etc/ssl/example.org';      // where the certificate and the key are stored

$client = new Client([
    'username' => 'ops@example.org',
    'fs'       => new Filesystem(new LocalFilesystemAdapter('/var/lib/acme')),
    'mode'     => Client::MODE_STAGING, // Client::MODE_LIVE once this works
]);

$order = $client->createOrder($domains);
$challengeDirectory = $webRoot . '/.well-known/acme-challenge';
if (!is_dir($challengeDirectory)) {
    mkdir($challengeDirectory, 0755, true);
}

foreach ($client->authorize($order) as $authorization) {
    // publish the challenge file
    $file = $authorization->getFile();
    $path = $challengeDirectory . '/' . $file->getFilename();
    file_put_contents($path, $file->getContents());

    // check it is reachable, then let Let's Encrypt validate it
    if (!$client->selfTest($authorization, Client::VALIDATION_HTTP)) {
        throw new RuntimeException('The challenge file of ' . $authorization->getDomain() . ' is not reachable');
    }
    if (!$client->validate($authorization->getHttpChallenge())) {
        throw new RuntimeException('The validation of ' . $authorization->getDomain() . ' is still pending');
    }

    unlink($path);
}

$certificate = $client->getCertificate($order);

if (!is_dir($target)) {
    mkdir($target, 0755, true);
}
file_put_contents($target . '/fullchain.pem', $certificate->getCertificate());
touch($target . '/privkey.pem');
chmod($target . '/privkey.pem', 0600);
file_put_contents($target . '/privkey.pem', $certificate->getPrivateKey());

echo 'Certificate valid until ', $certificate->getExpiryDate()->format('Y-m-d'), PHP_EOL;
```

For DNS-01, create the TXT record of `getTxtRecord()` instead of the file, self-test with `Client::VALIDATION_DNS`
and validate `getDnsChallenge()`. Errors are thrown as exceptions, see [Error handling](#error-handling).


## Customization

All options of the client:

| Option | Default | Description |
|---|---|---|
| `username` | required | contact email address of the account, also names the directory of the account key |
| `fs` | required, unless `account_key` is an instance | Flysystem 3 filesystem the account key is stored in |
| `basePath` | `le` | directory in `fs` the account keys are stored under |
| `mode` | `Client::MODE_LIVE` | `Client::MODE_LIVE` or `Client::MODE_STAGING` of Let's Encrypt |
| `baseUriOverride` | | directory URL of another ACME CA, instead of `mode`, see [Use another ACME CA](#use-another-acme-ca) |
| `key_length` | `4096` | bits of the generated RSA keys, for the account key and the certificate keys |
| `allow_chain_without_intermediate` | `false` | accept certificates issued directly from a root, see [Use another ACME CA](#use-another-acme-ca) |
| `http_client` | Guzzle | PSR-18 client for the ACME API, see [Use your own HTTP client](#use-your-own-http-client) |
| `http_timeout` | `120` | seconds the default HTTP client waits for a response |
| `source_ip` | | local IP address the default HTTP client binds to |
| `user_agent` | | name and version of your application, sent in front of the User-Agent of the library |
| `self_test_http_client` | Guzzle | PSR-18 client for the self-tests |
| `request_factory`, `stream_factory` | guzzlehttp/psr7 | PSR-17 factories |
| `account_key` | key in `fs` | own account key, see [Use your own account key](#use-your-own-account-key) |
| `self_test` | `SelfTester` | own self-test, see [Use your own self-test](#use-your-own-self-test) |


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


### Use another ACME CA

Instead of `mode`, pass the directory URL of any ACME CA as `baseUriOverride`:

```php
$client = new Client([
    'username'        => 'ops@example.org',
    'fs'              => $filesystem,
    'baseUriOverride' => 'https://acme.example.com/directory',
]);
```

CAs that require an [External Account Binding](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3.4) need it
added to the registration, see [Extend the account registration](#extend-the-account-registration).

A certificate chain without intermediate certificate is rejected with a `CertificateParsingException`, since most
TLS clients cannot verify such a certificate unless they trust its issuer directly. Public CAs like Let's Encrypt
always send an intermediate. If you use a private CA that issues certificates directly from its root, set the
`allow_chain_without_intermediate` option to `true` when creating the client: `getCertificate()` then only contains
the end-entity certificate, and `getIntermediate()` / `getIntermediates()` are empty.


### Use your own certificate key

By default a new RSA key of `key_length` bits is generated for every certificate. To use another key,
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


### Use your own self-test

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


## Error handling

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
  `Retry-After` headers are now respected before every poll, not only after the finalization.


## Running the tests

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

Before a release, `tests/letsencrypt-staging.php` runs the whole flow against Let's Encrypt's staging environment,
for domains you control, and checks the certificate. It publishes the HTTP-01 files into a web root or asks you to
create the DNS-01 records, see `php tests/letsencrypt-staging.php --help`:

```bash
php tests/letsencrypt-staging.php --email=ops@example.org --domain=example.org --webroot=/var/www/html
```

[PHPStan](https://phpstan.org/) checks the library on level 8 and the tests on level 5, against all supported PHP
versions; GitHub Actions runs it as well:

```bash
composer analyse
```
