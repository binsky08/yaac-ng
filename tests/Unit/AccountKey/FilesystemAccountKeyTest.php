<?php

namespace binsky\yaac\Tests\Unit\AccountKey;

use binsky\yaac\AccountKey\FilesystemAccountKey;
use binsky\yaac\Exceptions\OpensslKeyParsingException;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\Jwk;
use PHPUnit\Framework\TestCase;

final class FilesystemAccountKeyTest extends TestCase
{
    public function testUsesTheStoredKey(): void
    {
        $filesystem = Fixtures::memoryFilesystem();
        $filesystem->write('le/ops-example-org/account.pem', Fixtures::rsaKey('account'));
        $key = new FilesystemAccountKey($filesystem, 'ops@example.org');

        self::assertSame('RS256', $key->getAlgorithm());
        self::assertSame(['e', 'kty', 'n'], array_keys($key->getJwk()));
        self::assertSame(Fixtures::thumbprintOfKey(Fixtures::rsaKey('account')), Jwk::thumbprint($key->getJwk()));
    }

    public function testGeneratesAndStoresAKeyOnFirstUse(): void
    {
        $filesystem = Fixtures::memoryFilesystem();
        $key = new FilesystemAccountKey($filesystem, 'Ops@Example.org', 'acme', 2048);

        self::assertFalse($filesystem->has('acme/ops-example-org/account.pem'), 'Nothing happens before first use');
        $jwk = $key->getJwk();

        self::assertSame('acme/ops-example-org/account.pem', $key->getPath());
        $stored = $filesystem->read($key->getPath());
        self::assertSame(2048, openssl_pkey_get_details(openssl_pkey_get_private($stored))['bits']);
        self::assertSame(Fixtures::thumbprintOfKey($stored), Jwk::thumbprint($jwk));
    }

    public function testSignaturesVerifyWithThePublicKeyOfTheJwk(): void
    {
        $filesystem = Fixtures::memoryFilesystem();
        $filesystem->write('le/ops-example-org/account.pem', Fixtures::rsaKey('account'));
        $key = new FilesystemAccountKey($filesystem, 'ops@example.org');

        $signature = $key->sign('protected.payload');

        self::assertSame(1, openssl_verify('protected.payload', $signature, Jwk::toPem($key->getJwk()), OPENSSL_ALGO_SHA256));
    }

    public function testRejectsAnInvalidStoredKey(): void
    {
        $filesystem = Fixtures::memoryFilesystem();
        $filesystem->write('le/ops-example-org/account.pem', 'garbage');
        $key = new FilesystemAccountKey($filesystem, 'ops@example.org');

        $this->expectException(OpensslKeyParsingException::class);
        $this->expectExceptionMessage('Invalid account key at le/ops-example-org/account.pem');

        @$key->getJwk();
    }
}
