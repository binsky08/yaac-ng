<?php

namespace binsky\yaac\AccountKey;

use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Helper;
use League\Flysystem\Filesystem;
use League\Flysystem\FilesystemException;
use OpenSSLAsymmetricKey;

/**
 * The RSA account key, stored in a Flysystem filesystem at <basePath>/<username>/account.pem
 *
 * The key is loaded on first use, or generated and stored if there is none yet.
 */
final class FilesystemAccountKey
{
    private OpenSSLAsymmetricKey $accountKey;
    private string $digest;

    public function __construct(
        private readonly Filesystem $filesystem,
        private readonly string     $username,
        private readonly string     $basePath = 'le',
        private readonly int        $keyLength = 4096
    )
    {
    }

    /**
     * Get the account key, generating and storing a new one on first use if there is none yet
     *
     * @throws FilesystemException|OpensslKeyParsingException
     */
    public function getAccountKey(): OpenSSLAsymmetricKey
    {
        if (!isset($this->accountKey)) {
            $path = $this->getPath('account.pem');
            if (!$this->filesystem->has($path)) {
                $this->filesystem->write($path, Helper::getNewKey($this->keyLength));
            }

            $key = openssl_pkey_get_private($this->filesystem->read($path));
            if ($key === false) {
                throw new OpensslKeyParsingException('Invalid account key at ' . $path);
            }
            $this->accountKey = $key;
        }

        return $this->accountKey;
    }

    /**
     * Get the header
     *
     * @return array
     * @throws FilesystemException|OpensslKeyParsingException
     */
    public function getJWKHeader(): array
    {
        return [
            'e' => Helper::toSafeString(Helper::getKeyDetails($this->getAccountKey())['rsa']['e']),
            'kty' => 'RSA',
            'n' => Helper::toSafeString(Helper::getKeyDetails($this->getAccountKey())['rsa']['n']),
        ];
    }

    /**
     * Get key fingerprint
     *
     * @return string
     * @throws FilesystemException|OpensslKeyParsingException
     */
    public function getDigest(): string
    {
        if (empty($this->digest)) {
            $this->digest = Helper::toSafeString(hash('sha256', json_encode($this->getJWKHeader()), true));
        }

        return $this->digest;
    }

    /**
     * Get a formatted path
     *
     * @param string|null $path
     * @return string
     */
    private function getPath(string|null $path = null): string
    {
        $userDirectory = preg_replace('/[^a-z0-9]+/', '-', strtolower($this->username));

        return $this->basePath . DIRECTORY_SEPARATOR . $userDirectory . ($path === null ? '' : DIRECTORY_SEPARATOR . $path);
    }
}
