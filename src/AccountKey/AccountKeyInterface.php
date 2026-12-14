<?php

namespace binsky\yaac\AccountKey;

use binsky\yaac\Exceptions\YaacException;

/**
 * The key of the ACME account, which signs every request to the ACME server (RFC 8555, section 6.2)
 *
 * Implement it to keep the account key elsewhere than in the filesystem, e.g. in an HSM, a KMS or Vault, and pass it
 * as account_key option of the Client. The public key must stay the same: a different key is a different account.
 */
interface AccountKeyInterface
{
    /**
     * The JWS algorithm of the signatures, e.g. "RS256" (RFC 7518, section 3.1)
     */
    public function getAlgorithm(): string;

    /**
     * The public key as JWK (RFC 7517), e.g. ['e' => ..., 'kty' => 'RSA', 'n' => ...] with base64url encoded values
     *
     * @return array<string, string>
     * @throws YaacException when the key is not available
     */
    public function getJwk(): array;

    /**
     * Sign the JWS signing input with the algorithm of getAlgorithm()
     *
     * @param string $data the JWS signing input (base64url encoded protected header "." base64url encoded payload)
     * @return string the raw signature, as JWS defines it for the algorithm (for ECDSA the concatenated R and S values,
     * not DER), not base64url encoded
     * @throws YaacException when signing fails
     */
    public function sign(string $data): string;
}
