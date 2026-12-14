<?php


namespace binsky\yaac\Data;

use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Helper;
use DateTime;

class Order
{
    protected DateTime $expiresAt;

    /**
     * Order constructor.
     * @param string[] $domains
     * @param string $url
     * @param string $status
     * @param string $expiresAt
     * @param array<array{type: string, value: string}> $identifiers
     * @param string[] $authorizations the authorization URLs
     * @param string $finalizeURL
     * @param string $certificate for asynchronous order support
     * @throws GenericYaacException when the expiry date cannot be parsed
     */
    public function __construct(
        protected array  $domains,
        protected string $url,
        protected string $status,
        string           $expiresAt,
        protected array  $identifiers,
        protected array  $authorizations,
        protected string $finalizeURL,
        protected string $certificate = '',
    )
    {
        $this->expiresAt = Helper::parseDate($expiresAt);
    }

    /**
     * Returns the order number, i.e. the last path segment of the order URL
     *
     * Only informational, use getURL() to fetch the order again with Client::getOrder().
     * @return string
     */
    public function getId(): string
    {
        return substr($this->url, strrpos($this->url, '/') + 1);
    }

    /**
     * Returns the order URL
     * @return string
     */
    public function getURL(): string
    {
        return $this->url;
    }

    /**
     * Return set of authorizations for the order
     * @return string[]
     */
    public function getAuthorizationURLs(): array
    {
        return $this->authorizations;
    }

    /**
     * Returns order status
     * @return string
     */
    public function getStatus(): string
    {
        return $this->status;
    }

    /**
     * Returns expires at
     * @return DateTime
     */
    public function getExpiresAt(): DateTime
    {
        return $this->expiresAt;
    }

    /**
     * Returns domains as identifiers
     * @return array<array{type: string, value: string}>
     */
    public function getIdentifiers(): array
    {
        return $this->identifiers;
    }

    /**
     * Returns url
     * @return string
     */
    public function getFinalizeURL(): string
    {
        return $this->finalizeURL;
    }

    /**
     * Returns certificate
     * @return string
     */
    public function getCertificate(): string
    {
        return $this->certificate;
    }

    /**
     * Returns domains for the order
     * @return string[]
     */
    public function getDomains(): array
    {
        return $this->domains;
    }
}
