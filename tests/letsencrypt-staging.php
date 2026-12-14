<?php

/**
 * Manual end-to-end test against Let's Encrypt's staging environment, for domains you control.
 *
 * It registers (or reuses) a staging account, orders a certificate, publishes the challenges (into a web root, or by
 * asking you to), self-tests and validates them, downloads the certificate and checks it like the integration tests
 * do. Staging certificates are not trusted by browsers, and staging has much higher rate limits than production.
 *
 * HTTP-01 with the files written into the web root served for the domains:
 *   php tests/letsencrypt-staging.php --email=ops@example.org --domain=example.org --domain=www.example.org \
 *       --webroot=/var/www/html
 *
 * DNS-01, you create the TXT records when asked (also for wildcard domains):
 *   php tests/letsencrypt-staging.php --email=ops@example.org --domain=example.org --domain='*.example.org' \
 *       --challenge=dns
 *
 * Options:
 *   --email=ADDRESS      contact of the staging account (required)
 *   --domain=DOMAIN      domain of the certificate, repeatable (required)
 *   --challenge=TYPE     http (default) or dns
 *   --webroot=PATH       HTTP-01: write the challenge files to PATH/.well-known/acme-challenge, instead of asking you
 *   --account-dir=PATH   where the staging account key is kept, default .staging/account (ignored by git)
 *   --out=PATH           where the certificate and its key are written, default .staging/certificate
 *   --ecdsa              certify an ECDSA P-256 key instead of a generated RSA key
 *   --check-failure      first validate a challenge without publishing it, to see the error Let's Encrypt reports
 *                        (counts against the failed validation limit)
 *   --directory=URL      another ACME directory instead of Let's Encrypt staging, e.g. Pebble
 *   --insecure           do not verify the TLS certificate of the ACME server (only with --directory)
 */

require __DIR__ . '/../vendor/autoload.php';

use binsky\yaac\Client;
use binsky\yaac\Data\Authorization;
use binsky\yaac\Data\Certificate;
use binsky\yaac\Exceptions\ChallengeFailedException;
use binsky\yaac\Exceptions\YaacException;
use GuzzleHttp\Client as GuzzleClient;
use League\Flysystem\Filesystem;
use League\Flysystem\Local\LocalFilesystemAdapter;
use Psr\Http\Client\ClientExceptionInterface;

final class StagingTest
{
    private const STEP_WIDTH = 46;

    private Client $client;
    private float $start;
    /** @var string[] challenge files written into the web root, removed again at the end */
    private array $publishedFiles = [];

    /**
     * @param string[] $domains
     */
    public function __construct(
        private readonly array   $domains,
        private readonly string  $email,
        private readonly string  $challenge,
        private readonly ?string $webRoot,
        private readonly string  $accountDirectory,
        private readonly string  $outputDirectory,
        private readonly bool    $ecdsa,
        private readonly bool    $checkFailure,
        ?string                  $directory,
        bool                     $insecure,
    )
    {
        $this->start = microtime(true);
        $config = [
            'username' => $email,
            'fs' => new Filesystem(new LocalFilesystemAdapter($accountDirectory)),
            'key_length' => 2048,
            'user_agent' => 'yaac-ng-staging-test/1.0',
        ];
        if ($directory === null) {
            $config['mode'] = Client::MODE_STAGING;
        } else {
            $config['baseUriOverride'] = $directory;
        }
        if ($insecure) {
            $config['http_client'] = new GuzzleClient(['verify' => false, 'timeout' => Client::HTTP_TIMEOUT]);
        }
        $this->client = new Client($config);
    }

    public function run(): void
    {
        $this->info(sprintf('Domains: %s, challenge: %s', implode(', ', $this->domains), $this->challenge));

        $account = $this->step('Register or look up the account', fn() => $this->client->getAccount());
        $this->check($account->isValid(), 'the account is valid');
        $this->info('Account: ' . $account->getAccountURL());
        $refreshed = $this->step('Fetch the account again (POST-as-GET)', fn() => $this->client->getAccount());
        $this->check($refreshed->getAccountURL() === $account->getAccountURL(), 'the account URL stays the same');

        if ($this->checkFailure) {
            $this->checkFailedValidation();
        }

        $order = $this->step('Create the order', fn() => $this->client->createOrder($this->domains));
        $this->info('Order: ' . $order->getURL());
        $authorizations = $this->step('Fetch the authorizations', fn() => $this->client->authorize($order));
        $this->check(count($authorizations) === count($this->domains), 'one authorization per domain');

        try {
            $this->prove($authorizations);
            $this->check($this->step('Check the order is ready', fn() => $this->client->isReady($order)), 'the order is ready');

            $key = $this->ecdsa ? $this->ecdsaKey() : null;
            $certificate = $this->step(
                'Finalize the order and download the certificate',
                fn() => $this->client->getCertificate($order, privateKey: $key)
            );
        } finally {
            $this->removePublishedFiles();
        }

        $this->checkCertificate($certificate, $key);
        $fetched = $this->step('Fetch the order by its URL', fn() => $this->client->getOrder($order->getURL()));
        $this->check($fetched->getStatus() === 'valid', 'the order is valid');
        $this->store($certificate);

        $this->info(sprintf('All checks passed in %.1f s', microtime(true) - $this->start));
    }

    /**
     * Publishes all challenges first, then self-tests and validates them, so DNS only has to propagate once
     *
     * @param Authorization[] $authorizations
     */
    private function prove(array $authorizations): void
    {
        $pending = [];
        foreach ($authorizations as $authorization) {
            $domain = $authorization->getDomain();
            $challenge = $this->challenge === Client::VALIDATION_HTTP
                ? $authorization->getHttpChallenge()
                : $authorization->getDnsChallenge();
            if ($challenge === null) {
                throw new RuntimeException(
                    "$domain offers no {$this->challenge} challenge" . ($this->challenge === Client::VALIDATION_HTTP
                        ? ', wildcard domains need --challenge=dns' : '')
                );
            }
            // Let's Encrypt reuses recent validations of the account, these need nothing to be published
            if ($challenge->getStatus() === 'valid') {
                $this->info("$domain is already validated");
                continue;
            }
            $pending[] = [$authorization, $challenge];
        }
        if ($pending === []) {
            return;
        }

        $this->publish(array_column($pending, 0));

        foreach ($pending as [$authorization]) {
            $domain = $authorization->getDomain();
            while (!$this->step("Self-test $domain", fn() => $this->client->selfTest($authorization, $this->challenge, 10))) {
                $this->retryOrAbort(
                    "The challenge of $domain is not reachable yet."
                    . ($this->challenge === Client::VALIDATION_DNS
                        ? ' If the record is correct, a DNS resolver may still cache its absence, up to the negative'
                        . ' caching time of the SOA of the zone.'
                        : '')
                );
            }
            $this->check(true, "the challenge of $domain is reachable");
        }

        if ($this->challenge === Client::VALIDATION_DNS) {
            $this->info('Waiting 30 s for the DNS to propagate to all of Let\'s Encrypt\'s validation perspectives');
            sleep(30);
        }

        foreach ($pending as [$authorization, $challenge]) {
            $domain = $authorization->getDomain();
            try {
                $valid = $this->step("Validate $domain", fn() => $this->client->validate($challenge));
            } catch (ChallengeFailedException $exception) {
                $this->info('Challenges: ' . json_encode($exception->getAuthorizationData()['challenges'] ?? [], JSON_UNESCAPED_SLASHES));
                throw $exception;
            }
            $this->check($valid, "$domain is validated");
        }
    }

    /**
     * Writes the HTTP-01 files into the web root, or asks to publish all files or TXT records at once
     *
     * @param Authorization[] $authorizations
     */
    private function publish(array $authorizations): void
    {
        $instructions = [];
        foreach ($authorizations as $authorization) {
            $file = $authorization->getFile();
            $record = $authorization->getTxtRecord();
            if ($this->challenge === Client::VALIDATION_HTTP && $file !== null) {
                if ($this->webRoot !== null) {
                    $this->writeFile($file->getFilename(), $file->getContents());
                    continue;
                }
                $instructions[] = sprintf(
                    "http://%s/.well-known/acme-challenge/%s\n      with the content %s",
                    $authorization->getDomain(),
                    $file->getFilename(),
                    $file->getContents()
                );
            } elseif ($record !== null) {
                $instructions[] = sprintf("%s\n      with the value %s", $record->getName(), $record->getValue());
            }
        }
        if ($instructions === []) {
            return;
        }

        $what = $this->challenge === Client::VALIDATION_HTTP ? 'Serve' : 'Create the TXT records';
        $note = $this->challenge === Client::VALIDATION_DNS && count($instructions) > 1
            ? "\n  Records with the same name are separate TXT records, both values must be present."
            : '';
        $this->ask("$what\n    " . implode("\n    ", $instructions) . $note);
    }

    private function writeFile(string $filename, string $contents): void
    {
        $directory = $this->webRoot . '/.well-known/acme-challenge';
        if (!is_dir($directory) && !mkdir($directory, 0755, true)) {
            throw new RuntimeException("Could not create $directory");
        }
        $path = $directory . '/' . $filename;
        if (file_put_contents($path, $contents) === false) {
            throw new RuntimeException("Could not write $path");
        }
        $this->publishedFiles[] = $path;
        $this->info("Wrote $path");
    }

    private function removePublishedFiles(): void
    {
        foreach ($this->publishedFiles as $path) {
            @unlink($path);
        }
        $this->publishedFiles = [];
    }

    /**
     * Validates a challenge that was not published, to see how a failed validation is reported
     */
    private function checkFailedValidation(): void
    {
        $domain = $this->domains[0];
        $order = $this->step("Create an order for $domain without publishing", fn() => $this->client->createOrder([$domain]));
        $authorization = $this->client->authorize($order)[0];
        $challenge = $this->challenge === Client::VALIDATION_HTTP
            ? $authorization->getHttpChallenge()
            : $authorization->getDnsChallenge();
        if ($challenge === null) {
            throw new RuntimeException("$domain offers no {$this->challenge} challenge");
        }

        echo str_pad('Validate the unpublished challenge ', self::STEP_WIDTH, '.'), ' ';
        try {
            $this->client->validate($challenge);
            echo "done\n";
            $this->check(false, 'the validation fails');
        } catch (ChallengeFailedException $exception) {
            echo "failed as expected\n";
            $this->check($exception->getType() !== null, 'Let\'s Encrypt reports a problem type');
            $this->info('Reported: ' . $exception->getMessage());
        }
    }

    private function checkCertificate(Certificate $certificate, ?string $key): void
    {
        $leaf = $certificate->getCertificate(false);
        $parsed = openssl_x509_parse($leaf);
        $this->check($parsed !== false, 'the certificate can be parsed');

        preg_match_all('/DNS:([^,\s]+)/', $parsed['extensions']['subjectAltName'] ?? '', $matches);
        $sans = array_map('strtolower', $matches[1]);
        $expected = array_map('strtolower', $this->domains);
        sort($sans);
        sort($expected);
        $this->check($sans === $expected, 'the certificate is valid for exactly the ordered domains');
        $this->check(
            openssl_x509_check_private_key($leaf, $certificate->getPrivateKey()),
            'the certificate belongs to the returned private key'
        );
        if ($key !== null) {
            $this->check($certificate->getPrivateKey() === $key, 'the supplied ECDSA key was certified');
        }
        $this->check($certificate->getIntermediates() !== [], 'the chain contains an intermediate certificate');
        $issuer = openssl_pkey_get_public($certificate->getIntermediates()[0]);
        $this->check($issuer !== false && openssl_x509_verify($leaf, $issuer) === 1, 'the intermediate signed the certificate');
        $this->check($certificate->getExpiryDate() > new DateTime(), 'the certificate is not expired');

        $this->info(sprintf(
            'Issuer: %s, valid until %s',
            implode(', ', $parsed['issuer'] ?? []),
            $certificate->getExpiryDate()->format(DateTimeInterface::RFC3339)
        ));
    }

    private function store(Certificate $certificate): void
    {
        if (!is_dir($this->outputDirectory) && !mkdir($this->outputDirectory, 0700, true)) {
            throw new RuntimeException("Could not create {$this->outputDirectory}");
        }
        file_put_contents($this->outputDirectory . '/fullchain.pem', $certificate->getCertificate());
        $keyFile = $this->outputDirectory . '/privkey.pem';
        touch($keyFile);
        chmod($keyFile, 0600);
        file_put_contents($keyFile, $certificate->getPrivateKey());
        $this->info("Stored the certificate and its key in {$this->outputDirectory}");
    }

    private function ecdsaKey(): string
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false || !openssl_pkey_export($key, $pem)) {
            throw new RuntimeException('Could not generate an ECDSA key');
        }

        return $pem;
    }

    /**
     * @template T
     * @param Closure(): T $action
     * @return T
     */
    private function step(string $name, Closure $action): mixed
    {
        echo str_pad($name . ' ', self::STEP_WIDTH, '.'), ' ';
        $start = microtime(true);
        try {
            $result = $action();
        } catch (Throwable $exception) {
            echo "failed\n";
            throw $exception;
        }
        printf("done (%.1f s)\n", microtime(true) - $start);

        return $result;
    }

    private function check(bool $condition, string $description): void
    {
        if (!$condition) {
            throw new RuntimeException("Check failed: $description");
        }
        echo "  \u{2714} $description\n";
    }

    private function info(string $message): void
    {
        echo "  $message\n";
    }

    private function ask(string $instruction): void
    {
        echo "\n  $instruction\n  Press Enter when done ";
        fgets(STDIN);
        echo "\n";
    }

    /**
     * Offers to retry a failed step, the order stays pending meanwhile
     */
    private function retryOrAbort(string $problem): void
    {
        echo "\n  $problem\n  Press Enter to test again, or type q and Enter to abort ";
        $answer = fgets(STDIN);
        echo "\n";
        if ($answer === false || trim($answer) === 'q') {
            throw new RuntimeException('Aborted: ' . $problem);
        }
    }
}

$options = getopt('', [
    'email:', 'domain:', 'challenge:', 'webroot:', 'account-dir:', 'out:', 'ecdsa', 'check-failure', 'directory:',
    'insecure', 'help',
]);
if ($options === false || isset($options['help']) || !isset($options['email'], $options['domain'])) {
    preg_match('#/\*\*(.*?)\*/#s', (string)file_get_contents(__FILE__), $usage);
    echo preg_replace('/^ ?\* ?/m', '', trim($usage[1] ?? '')), "\n";
    exit(isset($options['help']) ? 0 : 2);
}

$challenge = ['http' => Client::VALIDATION_HTTP, 'dns' => Client::VALIDATION_DNS][$options['challenge'] ?? 'http'] ?? null;
if ($challenge === null) {
    fwrite(STDERR, "--challenge must be http or dns\n");
    exit(2);
}
if (isset($options['insecure']) && !isset($options['directory'])) {
    fwrite(STDERR, "--insecure is only allowed together with --directory\n");
    exit(2);
}

$test = new StagingTest(
    (array)$options['domain'],
    (string)$options['email'],
    $challenge,
    isset($options['webroot']) ? rtrim((string)$options['webroot'], '/') : null,
    (string)($options['account-dir'] ?? __DIR__ . '/../.staging/account'),
    (string)($options['out'] ?? __DIR__ . '/../.staging/certificate'),
    isset($options['ecdsa']),
    isset($options['check-failure']),
    isset($options['directory']) ? (string)$options['directory'] : null,
    isset($options['insecure']),
);

try {
    $test->run();
} catch (YaacException|ClientExceptionInterface|RuntimeException|InvalidArgumentException $exception) {
    fwrite(STDERR, "\n" . get_class($exception) . ': ' . $exception->getMessage() . "\n");
    exit(1);
}
