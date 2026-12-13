<?php

namespace binsky\yaac\Data;

use binsky\yaac\Exceptions\CertificateParsingException;
use binsky\yaac\Helper;
use DateTime;

class Certificate
{
    protected string $certificate;
    /**
     * @var string[]
     */
    protected array $intermediateCertificates;
    protected DateTime $expiryDate;

    /**
     * Certificate constructor.
     * @param string $privateKey
     * @param string $csr
     * @param string $chain PEM certificate chain, the end-entity certificate first
     * @param bool $allowWithoutIntermediate accept a chain that only consists of the end-entity certificate,
     * for private CAs that issue certificates directly from their root
     * @throws CertificateParsingException if the chain cannot be parsed or, unless allowed, contains no intermediate
     */
    public function __construct(
        protected string $privateKey,
        protected string $csr,
        protected string $chain,
        bool             $allowWithoutIntermediate = false
    )
    {
        $this->intermediateCertificates = Helper::splitChain($chain);
        $this->certificate = array_shift($this->intermediateCertificates);
        if ($this->intermediateCertificates === [] && !$allowWithoutIntermediate) {
            throw new CertificateParsingException(
                'The certificate chain contains no intermediate certificate. If your CA issues certificates directly'
                . ' from its root, set the allow_chain_without_intermediate option of the client.'
            );
        }
        $this->expiryDate = Helper::getCertExpiryDate($this->certificate);
    }

    /**
     * Get the certificate signing request
     * @return string
     */
    public function getCsr(): string
    {
        return $this->csr;
    }

    /**
     * Get the expiry date of the current certificate
     * @return DateTime
     */
    public function getExpiryDate(): DateTime
    {
        return $this->expiryDate;
    }

    /**
     * Return the certificate as a multi-line string. By default, it includes the intermediate certificate as well.
     *
     * @param bool $asChain
     * @return string
     */
    public function getCertificate(bool $asChain = true): string
    {
        return $asChain ? $this->chain : $this->certificate;
    }

    /**
     * Return the intermediate certificate as a multi-line string
     *
     * If the chain contains several intermediate certificates, they are all returned, separated by a line break.
     * Empty only if a chain without intermediate was explicitly allowed.
     *
     * @return string
     */
    public function getIntermediate(): string
    {
        return implode("\n", $this->intermediateCertificates);
    }

    /**
     * Return the intermediate certificates of the chain, each as a multi-line string, in the order of the chain
     *
     * @return string[]
     */
    public function getIntermediates(): array
    {
        return $this->intermediateCertificates;
    }

    /**
     * Return the private key as a multi-line string
     * @return string
     */
    public function getPrivateKey(): string
    {
        return $this->privateKey;
    }
}
