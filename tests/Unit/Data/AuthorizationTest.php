<?php

namespace binsky\yaac\Tests\Unit\Data;

use binsky\yaac\Client;
use binsky\yaac\Data\Authorization;
use binsky\yaac\Data\Challenge;
use binsky\yaac\Data\File;
use binsky\yaac\Data\Record;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Tests\Support\Fixtures;
use PHPUnit\Framework\TestCase;

final class AuthorizationTest extends TestCase
{
    private const DIGEST = 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs';

    public function testExposesDomainExpiryAndDigest(): void
    {
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', self::DIGEST);

        self::assertSame('example.org', $authorization->getDomain());
        self::assertSame(gmmktime(12, 0, 0, 1, 2, 2030), $authorization->getExpires()->getTimestamp());
        self::assertSame(self::DIGEST, $authorization->getDigest());
        self::assertSame([], $authorization->getChallenges());
    }

    public function testRejectsInvalidExpiry(): void
    {
        $this->expectException(GenericYaacException::class);
        $this->expectExceptionMessage('Invalid date "tomorrow-ish" received from the ACME server');

        new Authorization('example.org', 'tomorrow-ish', self::DIGEST);
    }

    public function testWithoutChallengesThereIsNothingToProvide(): void
    {
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', self::DIGEST);

        self::assertNull($authorization->getHttpChallenge());
        self::assertNull($authorization->getDnsChallenge());
        self::assertNull($authorization->getFile());
        self::assertNull($authorization->getTxtRecord());
    }

    public function testSelectsChallengesByType(): void
    {
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', self::DIGEST);
        $tlsAlpn = $this->challenge('tls-alpn-01', 'token-tls');
        $http = $this->challenge(Client::VALIDATION_HTTP, 'token-http');
        $dns = $this->challenge(Client::VALIDATION_DNS, 'token-dns');
        $authorization->addChallenge($tlsAlpn);
        $authorization->addChallenge($http);
        $authorization->addChallenge($dns);

        self::assertSame([$tlsAlpn, $http, $dns], $authorization->getChallenges());
        self::assertSame($http, $authorization->getHttpChallenge());
        self::assertSame($dns, $authorization->getDnsChallenge());
    }

    public function testFileContainsKeyAuthorizationOfHttpChallenge(): void
    {
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', self::DIGEST);
        $authorization->addChallenge($this->challenge(Client::VALIDATION_DNS, 'token-dns'));
        $authorization->addChallenge($this->challenge(Client::VALIDATION_HTTP, 'token-http'));

        $file = $authorization->getFile();

        self::assertInstanceOf(File::class, $file);
        self::assertSame('token-http', $file->getFilename());
        self::assertSame('token-http.' . self::DIGEST, $file->getContents());
    }

    public function testTxtRecordContainsHashedKeyAuthorizationOfDnsChallenge(): void
    {
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', self::DIGEST);
        $authorization->addChallenge($this->challenge(Client::VALIDATION_HTTP, 'token-http'));
        $authorization->addChallenge($this->challenge(Client::VALIDATION_DNS, 'token-dns'));

        $record = $authorization->getTxtRecord();

        self::assertInstanceOf(Record::class, $record);
        self::assertSame('_acme-challenge.example.org', $record->getName());
        // RFC 8555, section 8.4: base64url(SHA-256(keyAuthorization))
        self::assertSame(
            Fixtures::base64UrlEncode(hash('sha256', 'token-dns.' . self::DIGEST, true)),
            $record->getValue()
        );
        self::assertSame(43, strlen($record->getValue()));
    }

    public function testTxtRecordForWildcardAuthorizationUsesBaseDomain(): void
    {
        // ACME servers return the identifier without the "*." prefix and set "wildcard": true
        $authorization = new Authorization('example.org', '2030-01-02T12:00:00Z', self::DIGEST);
        $authorization->addChallenge($this->challenge(Client::VALIDATION_DNS, 'token-dns'));

        self::assertSame('_acme-challenge.example.org', $authorization->getTxtRecord()->getName());
    }

    private function challenge(string $type, string $token): Challenge
    {
        return new Challenge('https://acme.test/authz/1', $type, 'pending', 'https://acme.test/chall/' . $type, $token);
    }
}
