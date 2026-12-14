<?php

namespace binsky\yaac\AccountKey;

use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Exceptions\OpensslSignatureGenerationException;
use binsky\yaac\Helper;
use League\Flysystem\Filesystem;
use League\Flysystem\FilesystemException;
use OpenSSLAsymmetricKey;

/**
 * The RSA account key, stored in a Flysystem filesystem at <basePath>/<username>/account.pem
 *
 * The key is loaded on first use, or generated and stored if there is none yet.
 * This is the default account key of the Client, configured by its fs, basePath, username and key_length options.
 */
final class FilesystemAccountKey implements AccountKeyInterface
{
    private OpenSSLAsymmetricKey $accountKey;

    public function __construct(
        private readonly Filesystem $filesystem,
        private readonly string     $username,
        private readonly string     $basePath = 'le',
        private readonly int        $keyLength = 4096
    )
    {
    }

    public function getAlgorithm(): string
    {
        return 'RS256';
    }

    /**
     * @return array{e: string, kty: string, n: string}
     * @throws FilesystemException|OpensslKeyParsingException
     */
    public function getJwk(): array
    {
        return [
            'e' => Helper::toSafeString(Helper::getKeyDetails($this->getAccountKey())['rsa']['e']),
            'kty' => 'RSA',
            'n' => Helper::toSafeString(Helper::getKeyDetails($this->getAccountKey())['rsa']['n']),
        ];
    }

    /**
     * @throws FilesystemException|OpensslKeyParsingException|OpensslSignatureGenerationException
     */
    public function sign(string $data): string
    {
        if (!openssl_sign($data, $signature, $this->getAccountKey(), OPENSSL_ALGO_SHA256)) {
            throw new OpensslSignatureGenerationException('Could not sign');
        }

        return $signature;
    }

    /**
     * The path of the key in the filesystem
     */
    public function getPath(): string
    {
        $userDirectory = preg_replace('/[^a-z0-9]+/', '-', strtolower($this->username));

        return $this->basePath . DIRECTORY_SEPARATOR . $userDirectory . DIRECTORY_SEPARATOR . 'account.pem';
    }

    /**
     * Get the account key, generating and storing a new one on first use if there is none yet
     *
     * @throws FilesystemException|OpensslKeyParsingException
     */
    private function getAccountKey(): OpenSSLAsymmetricKey
    {
        if (!isset($this->accountKey)) {
            $path = $this->getPath();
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
}
