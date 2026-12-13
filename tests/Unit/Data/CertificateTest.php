<?php

namespace binsky\yaac\Tests\Unit\Data;

use binsky\yaac\Data\Certificate;
use binsky\yaac\Exceptions\CertificateParsingException;
use binsky\yaac\Helper;
use binsky\yaac\Tests\Support\Fixtures;
use binsky\yaac\Tests\Support\TestCa;
use PHPUnit\Framework\TestCase;

final class CertificateTest extends TestCase
{
    public function testSplitsChainAndExposesParts(): void
    {
        $key = Fixtures::rsaKey();
        $csr = Helper::getCsr(['example.org'], $key);
        $leaf = trim(TestCa::issue($csr, ['example.org'], 45));
        $intermediate = trim(TestCa::certificate());
        $chain = $leaf . "\n" . $intermediate . "\n";

        $certificate = new Certificate($key, $csr, $chain);

        self::assertSame($chain, $certificate->getCertificate(), 'The full chain is returned by default');
        self::assertSame($chain, $certificate->getCertificate(true));
        self::assertSame($leaf, $certificate->getCertificate(false));
        self::assertSame($intermediate, $certificate->getIntermediate());
        self::assertSame([$intermediate], $certificate->getIntermediates());
        self::assertSame($key, $certificate->getPrivateKey());
        self::assertSame($csr, $certificate->getCsr());
        self::assertSame(openssl_x509_parse($leaf)['validTo_time_t'], $certificate->getExpiryDate()->getTimestamp());
    }

    public function testExposesEveryIntermediateOfLongerChains(): void
    {
        $key = Fixtures::rsaKey();
        $csr = Helper::getCsr(['example.org'], $key);
        $leaf = trim(TestCa::issue($csr, ['example.org']));
        $intermediate = trim(TestCa::certificate());
        $crossSigned = trim(TestCa::issue(Helper::getCsr(['cross.example.org'], Fixtures::rsaKey()), ['cross.example.org']));

        $certificate = new Certificate($key, $csr, "$leaf\n$intermediate\n$crossSigned\n");

        self::assertSame($leaf, $certificate->getCertificate(false));
        self::assertSame([$intermediate, $crossSigned], $certificate->getIntermediates());
        self::assertSame("$intermediate\n$crossSigned", $certificate->getIntermediate());
        self::assertSame(openssl_x509_parse($leaf)['validTo_time_t'], $certificate->getExpiryDate()->getTimestamp());
    }

    public function testRejectsChainWithoutIntermediateByDefault(): void
    {
        $key = Fixtures::rsaKey();
        $csr = Helper::getCsr(['example.org'], $key);

        $this->expectException(CertificateParsingException::class);
        $this->expectExceptionMessage('The certificate chain contains no intermediate certificate.');

        new Certificate($key, $csr, TestCa::issue($csr, ['example.org']));
    }

    public function testAcceptsChainWithoutIntermediateWhenAllowed(): void
    {
        $key = Fixtures::rsaKey();
        $csr = Helper::getCsr(['example.org'], $key);
        $leaf = trim(TestCa::issue($csr, ['example.org']));

        $certificate = new Certificate($key, $csr, $leaf . "\n", true);

        self::assertSame($leaf, $certificate->getCertificate(false));
        self::assertSame('', $certificate->getIntermediate());
        self::assertSame([], $certificate->getIntermediates());
    }

    public function testRejectsInvalidChain(): void
    {
        $key = Fixtures::rsaKey();

        $this->expectException(CertificateParsingException::class);

        new Certificate($key, Helper::getCsr(['example.org'], $key), 'garbage');
    }
}
