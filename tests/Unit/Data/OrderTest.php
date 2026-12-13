<?php

namespace binsky\yaac\Tests\Unit\Data;

use binsky\yaac\Data\Order;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OrderTest extends TestCase
{
    public function testExposesConstructorData(): void
    {
        $identifiers = [['type' => 'dns', 'value' => 'example.org']];
        $order = new Order(
            ['example.org'],
            'https://acme.test/acme/order/1001/2002',
            'pending',
            '2030-01-01T12:00:00Z',
            $identifiers,
            ['https://acme.test/acme/authz/1'],
            'https://acme.test/acme/finalize/1001/2002',
        );

        self::assertSame(['example.org'], $order->getDomains());
        self::assertSame('https://acme.test/acme/order/1001/2002', $order->getURL());
        self::assertSame('2002', $order->getId());
        self::assertSame('pending', $order->getStatus());
        self::assertSame($identifiers, $order->getIdentifiers());
        self::assertSame(['https://acme.test/acme/authz/1'], $order->getAuthorizationURLs());
        self::assertSame('https://acme.test/acme/finalize/1001/2002', $order->getFinalizeURL());
        self::assertSame('', $order->getCertificate(), 'The certificate URL defaults to an empty string');
    }

    public function testExposesCertificateUrl(): void
    {
        $order = new Order([], 'https://acme.test/o/1', 'valid', '2030-01-01T12:00:00Z', [], [], 'f', 'https://acme.test/cert/1');

        self::assertSame('https://acme.test/cert/1', $order->getCertificate());
    }

    #[DataProvider('expiryProvider')]
    public function testParsesExpiry(string $expires, int $expectedTimestamp): void
    {
        $order = new Order([], 'https://acme.test/o/1', 'pending', $expires, [], [], 'f');

        self::assertSame($expectedTimestamp, $order->getExpiresAt()->getTimestamp());
    }

    public static function expiryProvider(): array
    {
        $timestamp = gmmktime(12, 0, 0, 1, 1, 2030);

        return [
            'RFC 3339 (Let\'s Encrypt)' => ['2030-01-01T12:00:00Z', $timestamp],
            'fractional seconds (Pebble / Boulder)' => ['2030-01-01T12:00:00.123456789Z', $timestamp],
            'microseconds' => ['2030-01-01T12:00:00.5Z', $timestamp],
            'offset' => ['2030-01-01T13:00:00+01:00', $timestamp],
        ];
    }
}
