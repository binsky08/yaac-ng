<?php

namespace binsky\yaac\Exceptions;

/**
 * An error described by an ACME problem document (RFC 8555, section 6.7)
 */
abstract class ProblemException extends YaacException
{
    /**
     * @param string $message the problem type and detail are appended
     * @param array<string, mixed>|null $problem the decoded problem document
     */
    public function __construct(
        string                  $message,
        private readonly ?array $problem,
        int                     $code = 0,
        ?\Throwable             $previous = null
    )
    {
        if ($this->getType() !== null) {
            $message .= ': ' . $this->getType();
        }
        if ($this->getDetail() !== null) {
            $message .= ' (' . $this->getDetail() . ')';
        }

        parent::__construct($message, $code, $previous);
    }

    /**
     * Problem type, e.g. "urn:ietf:params:acme:error:rejectedIdentifier"
     */
    public function getType(): ?string
    {
        return isset($this->problem['type']) && is_string($this->problem['type']) ? $this->problem['type'] : null;
    }

    public function getDetail(): ?string
    {
        return isset($this->problem['detail']) && is_string($this->problem['detail']) ? $this->problem['detail'] : null;
    }

    /**
     * The decoded problem document, null if there is none
     *
     * @return array<string, mixed>|null
     */
    public function getProblem(): ?array
    {
        return $this->problem;
    }
}
