<?php

namespace binsky\yaac\Data;

use binsky\yaac\Client;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Helper;
use DateTime;

class Authorization
{
    protected DateTime $expires;

    /**
     * @var Challenge[]
     */
    protected array $challenges = [];

    /**
     * Authorization constructor.
     * @param string $domain
     * @param string $expires
     * @param string $digest
     * @throws GenericYaacException when the expiry date cannot be parsed
     */
    public function __construct(protected string $domain, string $expires, protected string $digest)
    {
        $this->expires = Helper::parseDate($expires);
    }

    /**
     * Add a challenge to the authorization
     * @param Challenge $challenge
     */
    public function addChallenge(Challenge $challenge): void
    {
        $this->challenges[] = $challenge;
    }

    /**
     * Return the domain that is being authorized
     * @return string
     */
    public function getDomain(): string
    {
        return $this->domain;
    }


    /**
     * Return the expiry of the authorization
     * @return DateTime
     */
    public function getExpires(): DateTime
    {
        return $this->expires;
    }

    /**
     * Return array of challenges
     * @return Challenge[]
     */
    public function getChallenges(): array
    {
        return $this->challenges;
    }

    /**
     * Return the HTTP challenge
     * @return Challenge|null null if the ACME server offers no HTTP-01 challenge, e.g. for wildcard domains
     */
    public function getHttpChallenge(): ?Challenge
    {
        foreach ($this->getChallenges() as $challenge) {
            if ($challenge->getType() == Client::VALIDATION_HTTP) {
                return $challenge;
            }
        }

        return null;
    }

    /**
     * Return the DNS challenge
     * @return Challenge|null null if the ACME server offers no DNS-01 challenge
     */
    public function getDnsChallenge(): ?Challenge
    {
        foreach ($this->getChallenges() as $challenge) {
            if ($challenge->getType() == Client::VALIDATION_DNS) {
                return $challenge;
            }
        }

        return null;
    }

    /**
     * Return File object for the given challenge
     * @return File|null null if the ACME server offers no HTTP-01 challenge, e.g. for wildcard domains
     */
    public function getFile(): ?File
    {
        $challenge = $this->getHttpChallenge();
        if ($challenge !== null) {
            return new File($challenge->getToken(), $challenge->getToken() . '.' . $this->digest);
        }
        return null;
    }

    /**
     * Returns the DNS record object
     *
     * @return Record|null null if the ACME server offers no DNS-01 challenge
     */
    public function getTxtRecord(): ?Record
    {
        $challenge = $this->getDnsChallenge();
        if ($challenge !== null) {
            $hash = hash('sha256', $challenge->getToken() . '.' . $this->digest, true);
            $value = Helper::toSafeString($hash);
            return new Record('_acme-challenge.' . $this->getDomain(), $value);
        }

        return null;
    }

    /**
     * Return this authorization digest
     * @return string
     */
    public function getDigest(): string
    {
        return $this->digest;
    }
}
