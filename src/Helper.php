<?php

namespace binsky\yaac;

use binsky\yaac\Exceptions\CertificateParsingException;
use binsky\yaac\Exceptions\CertificateSigningRequestException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use DateTime;
use InvalidArgumentException;
use JsonException;
use OpenSSLAsymmetricKey;
use OpenSSLCertificate;
use OpenSSLCertificateSigningRequest;

/**
 * Class Helper
 * This class contains helper methods for certificate handling
 * @package Afosto\Acme
 */
class Helper
{
    /**
     * Maximum length of the subject common name (RFC 5280, ub-common-name)
     */
    const COMMON_NAME_MAX_LENGTH = 64;

    /**
     * Convert a PEM encoded object (e.g. a CSR) to DER
     *
     * @param string $pem with LF or CRLF line endings, surrounding whitespace is ignored
     * @return string
     * @throws CertificateParsingException when the PEM data is no valid base64
     * @see https://eidson.info/post/php_eol_is_broken
     */
    public static function toDer(string $pem): string
    {
        // everything but the "-----BEGIN ...-----" and "-----END ...-----" lines
        $lines = array_filter(
            explode("\n", str_replace(["\r\n", "\r"], "\n", trim($pem))),
            static fn(string $line) => !str_starts_with($line, '-----')
        );

        $der = base64_decode(implode('', array_map('trim', $lines)), true);
        if ($der === false) {
            throw new CertificateParsingException('Invalid PEM data, the content is no valid base64');
        }

        return $der;
    }

    /**
     * Return certificate expiry date
     *
     * @param OpenSSLCertificate|string $certificate PEM encoded, the first certificate of a chain is used
     *
     * @return DateTime
     * @throws CertificateParsingException
     */
    public static function getCertExpiryDate(OpenSSLCertificate|string $certificate): DateTime
    {
        $info = openssl_x509_parse($certificate);
        if ($info === false) {
            throw new CertificateParsingException('Could not parse certificate');
        }
        $dateTime = new DateTime();
        $dateTime->setTimestamp($info['validTo_time_t']);

        return $dateTime;
    }

    /**
     * Get a new key
     *
     * @param int $keyLength
     * @return string
     * @throws OpensslKeyParsingException when OpenSSL cannot generate the key, e.g. because the length is too small
     */
    public static function getNewKey(int $keyLength): string
    {
        $key = openssl_pkey_new([
            'private_key_bits' => $keyLength,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($key === false || !openssl_pkey_export($key, $pem)) {
            throw new OpensslKeyParsingException(
                sprintf('Could not generate an RSA key of %d bits', $keyLength) . self::getOpensslErrors()
            );
        }

        return $pem;
    }

    /**
     * Validate domain names for an order or a CSR
     *
     * Accepts ASCII domain names (internationalized ones as A-labels, e.g. "xn--bcher-kva.example") with an optional
     * "*." wildcard prefix: labels of letters, digits, "-" and "_", 1 to 63 characters, not starting or ending with "-",
     * at most 253 characters in total. The ACME server may still reject a domain, e.g. one with "_" or without a
     * public suffix; this check makes sure a domain cannot change the meaning of the requests or of the CSR.
     *
     * @param array<mixed> $domains
     * @throws InvalidArgumentException for an empty list or an invalid domain
     */
    public static function validateDomains(array $domains): void
    {
        if ($domains === []) {
            throw new InvalidArgumentException('At least one domain is required');
        }

        $label = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
        foreach ($domains as $domain) {
            if (!is_string($domain)) {
                throw new InvalidArgumentException(sprintf('Domains must be strings, got %s', get_debug_type($domain)));
            }
            if (strlen($domain) > 253 || !preg_match("/^(?:\\*\\.)?$label(?:\\.$label)*$/i", $domain)) {
                throw new InvalidArgumentException(sprintf(
                    'Invalid domain "%s", expected an ASCII domain name like "www.example.org" or "*.example.org"'
                    . ' (internationalized domains as "xn--" A-labels)',
                    addcslashes($domain, "\0..\37\177..\377\\")
                ));
            }
        }
    }

    /**
     * Get a new CSR
     *
     * All domains are added as subjectAltName. The first domain that fits into the common name (up to 64 characters)
     * becomes the common name, the only attribute of the subject. If none fits, the subject stays empty.
     *
     * @param string[] $domains
     * @param OpenSSLAsymmetricKey|string $key the private key, PEM encoded if a string
     *
     * @return string
     * @throws CertificateSigningRequestException
     * @throws InvalidArgumentException for an invalid domain, see validateDomains()
     */
    public static function getCsr(array $domains, OpenSSLAsymmetricKey|string $key): string
    {
        // the domains are written into an OpenSSL configuration, which must not be injectable
        self::validateDomains($domains);

        // ACME CAs only take the identifiers from the CSR, other subject attributes are ignored (RFC 8555, section 7.4)
        $subject = [];
        foreach ($domains as $domain) {
            if (strlen($domain) <= self::COMMON_NAME_MAX_LENGTH) {
                $subject['commonName'] = $domain;
                break;
            }
        }

        $config = [
            '[req]',
            'distinguished_name=req_distinguished_name',
            '[req_distinguished_name]',
            '[v3_req]',
            '[v3_ca]',
            '[SAN]',
            'subjectAltName=' . implode(',', array_map(function ($domain) {
                return 'DNS:' . $domain;
            }, $domains)),
        ];

        // OpenSSL only takes the subjectAltName extension from a configuration file
        $fn = tempnam(sys_get_temp_dir(), 'yaac-csr');
        if ($fn === false || file_put_contents($fn, implode("\n", $config)) === false) {
            throw new CertificateSigningRequestException('Could not write the OpenSSL configuration of the CSR');
        }
        try {
            $csr = openssl_csr_new($subject, $key, [
                'config' => $fn,
                'req_extensions' => 'SAN',
                'digest_alg' => 'sha512',
            ]);
        } finally {
            unlink($fn);
        }

        // true means the CSR was created, but could not be signed
        if (!$csr instanceof OpenSSLCertificateSigningRequest) {
            throw new CertificateSigningRequestException('Could not create a CSR' . self::getOpensslErrors());
        }

        if (!openssl_csr_export($csr, $result)) {
            throw new CertificateSigningRequestException('CSR export failed' . self::getOpensslErrors());
        }

        return trim($result);
    }

    /**
     * Make a safe base64 string
     *
     * @param string $data
     *
     * @return string
     */
    public static function toSafeString(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * Parse a date sent by the ACME server (RFC 3339, e.g. "2030-01-01T12:00:00Z", also with fractions of seconds)
     *
     * @throws GenericYaacException when the date cannot be parsed
     */
    public static function parseDate(string $date): DateTime
    {
        // strtotime() alone would also accept "next week" or "a while ago"
        $rfc3339 = '/^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/';
        $timestamp = preg_match($rfc3339, $date) ? strtotime($date) : false;
        if ($timestamp === false) {
            throw new GenericYaacException(sprintf('Invalid date "%s" received from the ACME server', $date));
        }

        return (new DateTime())->setTimestamp($timestamp);
    }

    /**
     * Encode a value as JSON
     *
     * @param int $flags json_encode() flags, JSON_THROW_ON_ERROR is always added
     * @throws GenericYaacException when the value cannot be encoded, e.g. because of invalid UTF-8 in a domain
     */
    public static function jsonEncode(mixed $value, int $flags = 0): string
    {
        try {
            return json_encode($value, $flags | JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new GenericYaacException('Could not encode the data as JSON: ' . $exception->getMessage(), 0, $exception);
        }
    }

    /**
     * The JWK thumbprint (RFC 7638), base64url encoded, used in the key authorizations of the challenges
     *
     * Only the required members of the key type are hashed, in lexicographic order.
     *
     * @param array<string, mixed> $jwk
     * @throws GenericYaacException for unsupported key types
     */
    public static function getJwkThumbprint(array $jwk): string
    {
        $required = match ($jwk['kty'] ?? null) {
            'RSA' => ['e', 'kty', 'n'],
            'EC' => ['crv', 'kty', 'x', 'y'],
            'OKP' => ['crv', 'kty', 'x'],
            default => throw new GenericYaacException('Unsupported JWK key type for the thumbprint'),
        };

        $members = [];
        foreach ($required as $member) {
            if (!is_string($jwk[$member] ?? null)) {
                throw new GenericYaacException(sprintf('The JWK is missing the "%s" member', $member));
            }
            $members[$member] = $jwk[$member];
        }

        return self::toSafeString(hash('sha256', self::jsonEncode($members, JSON_UNESCAPED_SLASHES), true));
    }

    /**
     * Get the key information
     *
     * @param OpenSSLAsymmetricKey $key
     * @return array<string, mixed> e.g. ["bits" => int, "key" => string, "rsa" => array, "ec" => array, "type" => int]
     * @throws OpensslKeyParsingException
     */
    public static function getKeyDetails(OpenSSLAsymmetricKey $key): array
    {
        $accountDetails = openssl_pkey_get_details($key);
        if ($accountDetails === false) {
            throw new OpensslKeyParsingException('Could not load account details');
        }

        return $accountDetails;
    }

    /**
     * Split a PEM certificate chain (RFC 8555, section 9.1) into its certificates
     *
     * Accepts any number of certificates, separated by any amount of whitespace, with LF or CRLF line endings.
     *
     * @param string $chain
     * @return non-empty-list<string> PEM certificates with LF line endings, the end-entity certificate first
     * @throws CertificateParsingException if the chain contains no certificate or anything besides certificates
     */
    public static function splitChain(string $chain): array
    {
        $chain = str_replace(["\r\n", "\r"], "\n", $chain);
        $pattern = '/-----BEGIN CERTIFICATE-----\n.+?\n-----END CERTIFICATE-----/s';

        // preg_* fail (false / null) e.g. when the backtrack limit is exceeded by a huge input
        $remainder = preg_replace($pattern, '', $chain);
        if (!preg_match_all($pattern, $chain, $certificates) || $remainder === null || trim($remainder) !== '') {
            throw new CertificateParsingException('Could not parse certificate string');
        }

        return $certificates[0];
    }

    /**
     * Split a certificate chain into the end-entity certificate and its intermediate certificate(s)
     *
     * @param string $chain
     * @return string[] [$domain, $intermediate], $intermediate contains all further certificates separated by a
     * line break
     * @throws CertificateParsingException if the chain cannot be parsed or contains no intermediate certificate
     */
    public static function splitCertificate(string $chain): array
    {
        $certificates = self::splitChain($chain);
        $domain = array_shift($certificates);

        if ($certificates === []) {
            throw new CertificateParsingException('The certificate chain contains no intermediate certificate');
        }

        return [$domain, implode("\n", $certificates)];
    }

    /**
     * The pending error messages of OpenSSL, as suffix for an exception message (empty if there are none)
     */
    private static function getOpensslErrors(): string
    {
        $errors = [];
        while (($error = openssl_error_string()) !== false) {
            $errors[] = $error;
        }

        return $errors === [] ? '' : ': ' . implode('; ', $errors);
    }
}
