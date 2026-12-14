<?php

namespace binsky\yaac\Tests\Support;

use PHPUnit\Framework\Assert;

trait AssertsBadNonceRetries
{
    /**
     * The retry is the same request, signed again with the nonce the badNonce response provided (RFC 8555, section 6.5)
     *
     * @param array $rejected the recorded exchange rejected with badNonce
     * @param array|null $retry the recorded exchange that followed it
     */
    public static function assertRetriedWithTheNonceOfTheRejection(array $rejected, ?array $retry): void
    {
        Assert::assertNotNull($retry, 'The rejected request must be retried');
        Assert::assertSame((string)$rejected['request']->getUri(), (string)$retry['request']->getUri());
        Assert::assertSame(
            RecordingHttpClient::payload($rejected['request']),
            RecordingHttpClient::payload($retry['request']),
            'The retry must carry the same payload'
        );

        $offeredNonce = $rejected['response']->getHeaderLine('Replay-Nonce');
        $rejectedNonce = RecordingHttpClient::protectedHeader($rejected['request'])['nonce'];
        $retryNonce = RecordingHttpClient::protectedHeader($retry['request'])['nonce'];
        Assert::assertNotSame('', $offeredNonce, 'A badNonce response must offer a fresh nonce');
        Assert::assertSame($offeredNonce, $retryNonce, 'The retry must use the nonce of the badNonce response');
        Assert::assertNotSame($rejectedNonce, $retryNonce);
        Assert::assertNotSame(
            json_decode((string)$rejected['request']->getBody(), true)['signature'],
            json_decode((string)$retry['request']->getBody(), true)['signature'],
            'The retry must be signed again'
        );
    }
}
