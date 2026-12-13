<?php

namespace binsky\yaac\Tests\Support;

use RuntimeException;

/**
 * A throw-away certificate authority acting as the "intermediate" of the fake ACME server.
 */
final class TestCa
{
    private static ?string $certificate = null;

    public static function certificate(): string
    {
        if (self::$certificate === null) {
            $key = Fixtures::rsaKey('test-ca');
            $csr = self::withConfig("[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
                static fn(string $config) => openssl_csr_new(['commonName' => 'yaac-ng Fake Test Intermediate'], $key, [
                    'config' => $config,
                    'digest_alg' => 'sha256',
                ])
            );
            $certificate = self::withConfig("[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
                static fn(string $config) => openssl_csr_sign($csr, null, $key, 3650, [
                    'config' => $config,
                    'x509_extensions' => 'ext',
                    'digest_alg' => 'sha256',
                ], 1)
            );
            self::$certificate = self::export($certificate);
        }

        return self::$certificate;
    }

    /**
     * Sign a CSR, issuing a leaf certificate for the given DNS names (as a real CA does, from the order identifiers)
     *
     * @param string[] $dnsNames
     */
    public static function issue(string $csrPem, array $dnsNames, int $days = 90): string
    {
        $sans = implode(',', array_map(static fn(string $name) => 'DNS:' . $name, $dnsNames));
        $certificate = self::withConfig("[ext]\nbasicConstraints=critical,CA:FALSE\nsubjectAltName=$sans\n",
            static fn(string $config) => openssl_csr_sign($csrPem, self::certificate(), Fixtures::rsaKey('test-ca'), $days, [
                'config' => $config,
                'x509_extensions' => 'ext',
                'digest_alg' => 'sha256',
            ], random_int(2, PHP_INT_MAX))
        );

        return self::export($certificate);
    }

    private static function withConfig(string $extensions, callable $callback)
    {
        $file = tempnam(sys_get_temp_dir(), 'yaac-test-ca');
        file_put_contents($file, "[req]\ndistinguished_name=dn\n[dn]\n" . $extensions);
        try {
            $result = $callback($file);
        } finally {
            unlink($file);
        }
        if ($result === false) {
            throw new RuntimeException('OpenSSL operation failed: ' . openssl_error_string());
        }

        return $result;
    }

    private static function export($certificate): string
    {
        if (!openssl_x509_export($certificate, $pem)) {
            throw new RuntimeException('Could not export certificate');
        }

        return $pem;
    }
}
