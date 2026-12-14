<?php

namespace binsky\yaac\Exceptions;

use binsky\yaac\Data\Challenge;

/**
 * The ACME server could not validate a challenge, so the authorization will never become valid
 *
 * The problem document is the "error" of the challenge, e.g. the HTTP status the CA received for the challenge file.
 */
class ChallengeFailedException extends ProblemException
{
    /**
     * @param Challenge $challenge the challenge that was validated
     * @param array<string, mixed> $authorization the decoded authorization object returned by the ACME server
     */
    public function __construct(
        private readonly Challenge $challenge,
        private readonly array     $authorization,
        ?\Throwable                $previous = null
    )
    {
        $identifier = $authorization['identifier']['value'] ?? 'unknown identifier';
        if (!empty($authorization['wildcard'])) {
            $identifier = '*.' . $identifier;
        }
        $status = $authorization['status'] ?? 'unknown';

        $message = sprintf('Validation of the %s challenge for %s failed', $challenge->getType(), $identifier);
        if ($status !== 'invalid') {
            $message .= sprintf(', the authorization is %s', $status);
        }

        parent::__construct($message, self::findProblem($challenge, $authorization), 0, $previous);
    }

    public function getChallenge(): Challenge
    {
        return $this->challenge;
    }

    /**
     * The decoded authorization object, including all challenges and their "validationRecord"
     *
     * @return array<string, mixed>
     */
    public function getAuthorizationData(): array
    {
        return $this->authorization;
    }

    /**
     * @param array<string, mixed> $authorization
     * @return array<string, mixed>|null
     */
    private static function findProblem(Challenge $challenge, array $authorization): ?array
    {
        $problem = null;
        foreach ($authorization['challenges'] ?? [] as $challengeData) {
            if (!isset($challengeData['error']) || !is_array($challengeData['error'])) {
                continue;
            }
            // prefer the error of the validated challenge
            if (($challengeData['url'] ?? null) === $challenge->getUrl()) {
                return $challengeData['error'];
            }
            $problem ??= $challengeData['error'];
        }

        return $problem;
    }
}
