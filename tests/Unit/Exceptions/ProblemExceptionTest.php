<?php

namespace binsky\yaac\Tests\Unit\Exceptions;

use binsky\yaac\Data\Challenge;
use binsky\yaac\Exceptions\ChallengeFailedException;
use binsky\yaac\Exceptions\OrderFailedException;
use PHPUnit\Framework\TestCase;

final class ProblemExceptionTest extends TestCase
{
    private const CHALLENGE_URL = 'https://acme.test/chall/1';

    public function testChallengeFailedPrefersTheErrorOfTheValidatedChallenge(): void
    {
        $exception = new ChallengeFailedException($this->challenge(), $this->authorization('invalid', [
            ['type' => 'dns-01', 'url' => 'https://acme.test/chall/2', 'status' => 'invalid', 'error' => ['detail' => 'other']],
            ['type' => 'http-01', 'url' => self::CHALLENGE_URL, 'status' => 'invalid', 'error' => ['detail' => 'own']],
        ]));

        self::assertSame('own', $exception->getDetail());
        self::assertNull($exception->getType());
        self::assertSame('Validation of the http-01 challenge for example.org failed (own)', $exception->getMessage());
    }

    public function testChallengeFailedFallsBackToTheErrorOfAnotherChallenge(): void
    {
        $exception = new ChallengeFailedException($this->challenge(), $this->authorization('invalid', [
            ['type' => 'http-01', 'url' => self::CHALLENGE_URL, 'status' => 'pending'],
            ['type' => 'dns-01', 'url' => 'https://acme.test/chall/2', 'status' => 'invalid', 'error' => ['detail' => 'other']],
        ]));

        self::assertSame('other', $exception->getDetail());
    }

    public function testChallengeFailedDescribesAuthorizationsThatAreNotInvalid(): void
    {
        $authorization = $this->authorization('expired', [
            ['type' => 'http-01', 'url' => self::CHALLENGE_URL, 'status' => 'pending'],
        ]);
        $authorization['wildcard'] = true;

        $exception = new ChallengeFailedException($this->challenge(), $authorization);

        self::assertSame(
            'Validation of the http-01 challenge for *.example.org failed, the authorization is expired',
            $exception->getMessage()
        );
        self::assertNull($exception->getProblem());
        self::assertSame($authorization, $exception->getAuthorizationData());
    }

    public function testChallengeFailedToleratesIncompleteAuthorizations(): void
    {
        $exception = new ChallengeFailedException($this->challenge(), []);

        self::assertSame(
            'Validation of the http-01 challenge for unknown identifier failed, the authorization is unknown',
            $exception->getMessage()
        );
    }

    public function testOrderFailedCarriesTheErrorOfTheOrder(): void
    {
        $order = [
            'status' => 'invalid',
            'error' => ['type' => 'urn:ietf:params:acme:error:serverInternal', 'detail' => 'Error finalizing order'],
        ];

        $exception = new OrderFailedException('https://acme.test/order/1', $order);

        self::assertSame(
            'Could not obtain certificate, order https://acme.test/order/1 is invalid: '
            . 'urn:ietf:params:acme:error:serverInternal (Error finalizing order)',
            $exception->getMessage()
        );
        self::assertSame('https://acme.test/order/1', $exception->getOrderUrl());
        self::assertSame($order, $exception->getOrderData());
        self::assertSame($order['error'], $exception->getProblem());
    }

    public function testOrderFailedWithoutError(): void
    {
        $exception = new OrderFailedException('https://acme.test/order/1', ['status' => 'invalid', 'error' => 'no object']);

        self::assertSame('Could not obtain certificate, order https://acme.test/order/1 is invalid', $exception->getMessage());
        self::assertNull($exception->getProblem());
    }

    private function challenge(): Challenge
    {
        return new Challenge('https://acme.test/authz/1', 'http-01', 'pending', self::CHALLENGE_URL, 'token');
    }

    private function authorization(string $status, array $challenges): array
    {
        return [
            'identifier' => ['type' => 'dns', 'value' => 'example.org'],
            'status' => $status,
            'challenges' => $challenges,
        ];
    }
}
