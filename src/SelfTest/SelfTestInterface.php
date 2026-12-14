<?php

namespace binsky\yaac\SelfTest;

use binsky\yaac\Data\Authorization;

/**
 * Checks whether a challenge is reachable, before the ACME server is asked to validate it (Client::selfTest())
 *
 * Implement it to check the challenges differently, e.g. with an own DNS resolver instead of Cloudflare's
 * DNS-over-HTTPS API, and pass it as self_test option of the Client.
 */
interface SelfTestInterface
{
    /**
     * Whether the HTTP-01 challenge file of the authorization is served with the expected content
     *
     * @param Authorization $authorization provides the domain and the expected file (getFile())
     * @param int $maxAttempts how often to check before giving up
     * @return bool false as well if the authorization has no HTTP-01 challenge (getFile() is null)
     */
    public function testHttp(Authorization $authorization, int $maxAttempts): bool;

    /**
     * Whether the DNS-01 TXT record of the authorization has the expected value
     *
     * @param Authorization $authorization provides the expected record (getTxtRecord())
     * @param int $maxAttempts how often to check before giving up
     * @return bool false as well if the authorization has no DNS-01 challenge (getTxtRecord() is null)
     */
    public function testDns(Authorization $authorization, int $maxAttempts): bool;
}
