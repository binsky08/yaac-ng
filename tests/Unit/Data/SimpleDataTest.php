<?php

namespace binsky\yaac\Tests\Unit\Data;

use binsky\yaac\Data\Account;
use binsky\yaac\Data\Challenge;
use binsky\yaac\Data\File;
use binsky\yaac\Data\Record;
use binsky\yaac\Exceptions\CertificateParsingException;
use binsky\yaac\Exceptions\CertificateSigningRequestException;
use binsky\yaac\Exceptions\GenericYaacException;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Exceptions\OpensslSignatureGenerationException;
use binsky\yaac\Exceptions\YaacException;
use DateTime;
use PHPUnit\Framework\TestCase;

final class SimpleDataTest extends TestCase
{
    public function testAccount(): void
    {
        $createdAt = new DateTime('2024-05-01T10:00:00Z');
        $account = new Account($createdAt, true, 'https://acme-v02.api.letsencrypt.org/acme/acct/123456789');

        self::assertSame('123456789', $account->getId());
        self::assertSame('https://acme-v02.api.letsencrypt.org/acme/acct/123456789', $account->getAccountURL());
        self::assertSame($createdAt, $account->getCreatedAt());
        self::assertTrue($account->isValid());
        self::assertFalse((new Account($createdAt, false, 'x/1'))->isValid());
    }

    public function testChallenge(): void
    {
        $challenge = new Challenge('https://acme.test/authz/1', 'http-01', 'pending', 'https://acme.test/chall/1', 'tok');

        self::assertSame('https://acme.test/authz/1', $challenge->getAuthorizationURL());
        self::assertSame('http-01', $challenge->getType());
        self::assertSame('pending', $challenge->getStatus());
        self::assertSame('https://acme.test/chall/1', $challenge->getUrl());
        self::assertSame('tok', $challenge->getToken());
    }

    public function testFileAndRecord(): void
    {
        $file = new File('name', 'contents');
        $record = new Record('_acme-challenge.example.org', 'value');

        self::assertSame('name', $file->getFilename());
        self::assertSame('contents', $file->getContents());
        self::assertSame('_acme-challenge.example.org', $record->getName());
        self::assertSame('value', $record->getValue());
    }

    /**
     * Callers rely on catching all library errors with a single catch block
     */
    public function testAllLibraryExceptionsShareACommonBaseClass(): void
    {
        foreach ([
                     CertificateParsingException::class,
                     CertificateSigningRequestException::class,
                     GenericYaacException::class,
                     OpensslKeyParsingException::class,
                     OpensslSignatureGenerationException::class,
                 ] as $class)
        {
            self::assertInstanceOf(YaacException::class, new $class());
            self::assertInstanceOf(\Exception::class, new $class());
        }
    }
}
